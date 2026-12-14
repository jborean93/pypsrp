import base64
import struct
import typing as t
import uuid

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7

from pypsrp._clixml import (
    AesSessionCipher,
    ClixmlObject,
    ClixmlPrimitive,
    ClixmlValue,
    SessionCipher,
)
from pypsrp._host_dispatch import HostResponse, LegacyHostDispatcher, get_host_dispatcher
from pypsrp.complex_objects import (
    Command,
    CommandParameter,
    GenericComplexObject,
    HostInfo,
    HostMethodIdentifier,
    ObjectMeta,
    ValueMeta,
)
from pypsrp.host import PSHost
from pypsrp.messages import (
    Message,
    MessageType,
    PipelineInput,
    PipelineOutput,
    RunspacePoolHostCall,
    RunspacePoolHostResponse,
    WarningRecord,
)
from pypsrp.powershell import PowerShell, RunspacePool
from pypsrp.serializer import LegacyValueCodec, Serializer, ValueCodec

# The host dispatch tests never use the runspace.
NO_RUNSPACE: RunspacePool = None  # pyright: ignore[reportAssignmentType]


class RecordingCodec:
    """A codec that writes each value as an <Obj> with the value as ToString."""

    def __init__(self) -> None:
        self.serialized: list[tuple[t.Any, ValueMeta]] = []
        self.deserialized: list[tuple[ClixmlValue, ValueMeta]] = []
        self.encoders: list[SessionCipher | None] = []
        self.decoders: list[SessionCipher | None] = []

    def new_encoder(self, cipher: SessionCipher | None) -> "RecordingEncoder":
        self.encoders.append(cipher)
        return RecordingEncoder(self)

    def new_decoder(self, cipher: SessionCipher | None) -> "RecordingDecoder":
        self.decoders.append(cipher)
        return RecordingDecoder(self)


class RecordingEncoder:
    def __init__(self, codec: RecordingCodec) -> None:
        self._codec = codec
        # The same value in a message is returned as the same node.
        self._nodes: dict[int, ClixmlObject] = {}

    def to_clixml(self, value: t.Any, slot: ValueMeta) -> ClixmlValue:
        self._codec.serialized.append((value, slot))
        node = self._nodes.get(id(value))
        if node is None:
            node = ClixmlObject(type_names=["Test.Value", "System.Object"], to_string=str(value))
            self._nodes[id(value)] = node
        return node


class RecordingDecoder:
    def __init__(self, codec: RecordingCodec) -> None:
        self._codec = codec

    def from_clixml(self, node: ClixmlValue, slot: ValueMeta) -> t.Any:
        self._codec.deserialized.append((node, slot))
        if isinstance(node, ClixmlObject):
            return "decoded:%s" % node.to_string
        elif isinstance(node, ClixmlPrimitive):
            return "decoded:%s" % node.value
        return "decoded:None"


def pack_message(message_type: int, xml: str) -> bytes:
    return struct.pack("<II", 2, message_type) + uuid.UUID(int=0).bytes_le * 2 + xml.encode()


def test_codecs_implement_protocol() -> None:
    serializer = Serializer()
    assert isinstance(serializer.value_codec, LegacyValueCodec)

    codec: ValueCodec = RecordingCodec()
    assert Serializer(value_codec=codec).value_codec is codec


def test_serialize_command_parameter_value() -> None:
    codec = RecordingCodec()
    serializer = Serializer(value_codec=codec)
    cmd = Command(cmd="Get-Item", protocol_version="2.3")
    cmd.args = [CommandParameter(name="Path", value="C:\\temp"), CommandParameter(name="Force", value=None)]

    actual = serializer.serialize(cmd)
    assert actual is not None

    # Only the parameter value is a caller value, the None value is written
    # as Nil by the serializer without calling the codec.
    assert [v for v, _ in codec.serialized] == ["C:\\temp"]
    assert codec.serialized[0][1].name == "V"

    values = actual.findall(".//*[@N='V']")
    assert [v.tag for v in values] == ["Obj", "Nil"]
    assert values[0].findtext("ToString") == "C:\\temp"

    # One encoder is created for the message, the serializer assigns the
    # RefIds so every RefId and TN RefId in the message is unique and the
    # repeated type names are a TNRef.
    assert len(codec.encoders) == 1
    ref_ids = [e.attrib["RefId"] for e in actual.iter() if e.tag == "Obj"]
    assert len(ref_ids) == len(set(ref_ids))
    tn_ids = [e.attrib["RefId"] for e in actual.iter() if e.tag == "TN"]
    assert len(tn_ids) == len(set(tn_ids))
    assert values[0].find("TN") is not None


def test_serialize_same_value_node_as_ref() -> None:
    codec = RecordingCodec()
    serializer = Serializer(value_codec=codec)
    value = object()
    cmd = Command(cmd="Get-Item", protocol_version="2.3")
    cmd.args = [CommandParameter(name="A", value=value), CommandParameter(name="B", value=value)]

    actual = serializer.serialize(cmd)
    assert actual is not None

    first, second = actual.findall(".//*[@N='V']")
    assert first.tag == "Obj"
    assert second.tag == "Ref"
    assert second.attrib["RefId"] == first.attrib["RefId"]

    # A new message gets a new encoder.
    serializer.serialize(cmd)
    assert len(codec.encoders) == 2


def test_serialize_optional_value_omitted() -> None:
    codec = RecordingCodec()
    serializer = Serializer(value_codec=codec)
    msg = RunspacePoolHostResponse(ci=1, mi=HostMethodIdentifier(value=11), mr="line")

    actual = serializer.serialize(msg)
    assert actual is not None

    assert [v for v, _ in codec.serialized] == ["line"]
    assert actual.find("MS/*[@N='mr']") is not None
    assert actual.find("MS/*[@N='me']") is None


def test_pack_pipeline_input_uses_codec() -> None:
    codec = RecordingCodec()
    msg = Message(2, None, None, PipelineInput(data=1), Serializer(value_codec=codec))

    data = msg.pack()

    assert [v for v, _ in codec.serialized] == [1]
    assert data[40:].startswith(b'<Obj RefId="0">')


def test_unpack_pipeline_output_uses_codec() -> None:
    codec = RecordingCodec()
    xml = '<Obj RefId="0"><ToString>output</ToString></Obj>'

    actual = Message.unpack(pack_message(MessageType.PIPELINE_OUTPUT, xml), Serializer(value_codec=codec))

    assert actual.message_type == MessageType.PIPELINE_OUTPUT
    assert isinstance(actual.data, PipelineOutput)
    assert actual.data.data == "decoded:output"
    node = codec.deserialized[0][0]
    assert isinstance(node, ClixmlObject)
    assert node.to_string == "output"


def test_unpack_record_uses_codec() -> None:
    codec = RecordingCodec()
    xml = '<Obj RefId="0"><ToString>warning</ToString></Obj>'

    actual = Message.unpack(pack_message(MessageType.WARNING_RECORD, xml), Serializer(value_codec=codec))

    # The value does not need to define MESSAGE_TYPE.
    assert actual.message_type == MessageType.WARNING_RECORD
    assert actual.data == "decoded:warning"


def test_unpack_host_call_args_use_codec() -> None:
    codec = RecordingCodec()
    xml = """<Obj RefId="0">
        <MS>
            <I64 N="ci">1</I64>
            <Obj N="mi" RefId="1">
                <TN RefId="0">
                    <T>System.Management.Automation.Remoting.RemoteHostMethodId</T>
                    <T>System.Enum</T>
                    <T>System.ValueType</T>
                    <T>System.Object</T>
                </TN>
                <ToString>WriteLine2</ToString>
                <I32>17</I32>
            </Obj>
            <Obj N="mp" RefId="2">
                <TN RefId="1">
                    <T>System.Collections.ArrayList</T>
                    <T>System.Object</T>
                </TN>
                <LST>
                    <S>first</S>
                    <I32>2</I32>
                </LST>
            </Obj>
        </MS>
    </Obj>"""

    actual = Message.unpack(pack_message(MessageType.RUNSPACEPOOL_HOST_CALL, xml), Serializer(value_codec=codec))

    # The call itself is protocol, each arg is a value.
    call = t.cast(RunspacePoolHostCall, actual.data)
    assert call.ci == 1
    assert isinstance(call.mi, HostMethodIdentifier)
    assert call.mp == ["decoded:first", "decoded:2"]
    assert [d for d, _ in codec.deserialized] == [ClixmlPrimitive("S", "first"), ClixmlPrimitive("I32", 2)]
    assert len(codec.decoders) == 1


def test_legacy_output_falls_back_to_generic_object() -> None:
    # A known type missing a mandatory property fails to deserialize.
    xml = """<Obj RefId="0">
        <TN RefId="0">
            <T>System.Management.Automation.Host.Coordinates</T>
            <T>System.Object</T>
        </TN>
        <Props><I32 N="X">1</I32></Props>
    </Obj>"""

    with pytest.warns(UserWarning, match="trying to deserialize as generic complex object"):
        actual = Message.unpack(pack_message(MessageType.PIPELINE_OUTPUT, xml), Serializer())

    output = t.cast(PipelineOutput, actual.data).data
    assert isinstance(output, GenericComplexObject)
    assert output.adapted_properties == {"X": 1}


def test_legacy_record_does_not_fall_back() -> None:
    serializer = Serializer()
    xml = '<Obj RefId="0"><MS /></Obj>'

    with pytest.raises(Exception, match="Mandatory return value"):
        Message.unpack(pack_message(MessageType.WARNING_RECORD, xml), serializer)

    # The typed legacy meta is still used for a record.
    record_xml = (
        '<Obj RefId="0"><ToString>w</ToString><MS><S N="InformationalRecord_Message">w</S>'
        '<B N="InformationalRecord_SerializeInvocationInfo">false</B></MS></Obj>'
    )
    record = serializer.deserialize_value(record_xml, ObjectMeta("Obj", object=WarningRecord))
    assert isinstance(record, WarningRecord)


def test_cipher_given_to_codec() -> None:
    codec = RecordingCodec()
    serializer = Serializer(value_codec=codec)
    serializer.serialize_value(1)
    assert codec.encoders == [None]

    cipher = AesSessionCipher(b"\x00" * 32)
    serializer.cipher = cipher
    serializer.serialize_value(1)
    serializer.deserialize_value("<S>a</S>")
    assert codec.encoders == [None, cipher]
    assert codec.decoders == [cipher]


def test_legacy_secure_string_uses_cipher() -> None:
    serializer = Serializer()
    serializer.cipher = AesSessionCipher(b"\x00" * 32)

    element = serializer.serialize("secret", ObjectMeta("SS"))
    assert element is not None
    assert serializer.deserialize(element) == "secret"


class TestHostDispatch:
    def test_no_host(self) -> None:
        assert get_host_dispatcher(None) is None

    def test_legacy_host_info(self) -> None:
        host = PSHost(None, None, False, "name", None, None, "1.0")
        dispatcher = get_host_dispatcher(host)
        assert isinstance(dispatcher, LegacyHostDispatcher)

        host_info = dispatcher.get_host_info()
        assert isinstance(host_info, HostInfo)
        assert host_info.host is host

    def test_legacy_invoke_with_result(self) -> None:
        host = PSHost(None, None, False, "host name", None, None, "1.0")
        call = RunspacePoolHostCall(ci=1, mi=HostMethodIdentifier(value=1), mp=[])

        actual = LegacyHostDispatcher(host).invoke(call, NO_RUNSPACE, None)

        assert actual == HostResponse(value="host name")

    def test_legacy_invoke_void(self) -> None:
        received: list[tuple[t.Any, ...]] = []

        class Host(PSHost):
            def SetShouldExit(self, runspace: RunspacePool, pipeline: PowerShell | None, exit_code: int) -> None:
                received.append((runspace, pipeline, exit_code))

        host = Host(None, None, False, None, None, None, None)
        call = RunspacePoolHostCall(ci=1, mi=HostMethodIdentifier(value=6), mp=[1])

        actual = LegacyHostDispatcher(host).invoke(call, NO_RUNSPACE, None)

        assert actual is None
        assert received == [(None, None, 1)]


class ReversingCipher:
    """A stand in session cipher, SessionCipher only needs encrypt/decrypt."""

    def encrypt(self, data: bytes) -> bytes:
        return data[::-1]

    def decrypt(self, data: bytes) -> bytes:
        return data[::-1]


def test_secure_string_with_custom_cipher() -> None:
    serializer = Serializer()
    serializer.cipher = ReversingCipher()

    element = serializer.serialize("ab", ObjectMeta("SS"))
    assert element is not None
    assert element.text == base64.b64encode("ab".encode("utf-16-le")[::-1]).decode()
    assert serializer.deserialize(element) == "ab"


def test_aes_session_cipher_matches_psrp_scheme() -> None:
    key = bytes(range(32))
    data = "secret value".encode("utf-16-le")

    # AES-256-CBC with a zero IV and PKCS7 padding as PSRP defines it.
    cipher = Cipher(algorithms.AES(key), modes.CBC(b"\x00" * 16))
    padder = PKCS7(128).padder()
    encryptor = cipher.encryptor()
    expected = encryptor.update(padder.update(data) + padder.finalize()) + encryptor.finalize()

    actual = AesSessionCipher(key)
    assert actual.encrypt(data) == expected
    assert actual.decrypt(expected) == data
