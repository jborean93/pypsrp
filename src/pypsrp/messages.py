# Copyright: (c) 2018, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

# Serializer is only imported for type annotations but serializer.py imports
# this module at runtime, the cycle is benign.
# pyright: reportImportCycles=false

from __future__ import annotations

import logging
import struct
import typing as t
import uuid
import xml.etree.ElementTree as ET

from pypsrp.complex_objects import (
    ApartmentState,
    CommandType,
    ComplexObject,
    DictionaryMeta,
    ErrorRecord,
    HostInfo,
    HostMethodIdentifier,
    InformationalRecord,
    ListMeta,
    ObjectMeta,
    Pipeline,
    ProgressRecordType,
    PSThreadOptions,
    RemoteStreamOptions,
    ValueMeta,
)

if t.TYPE_CHECKING:
    from pypsrp.serializer import Serializer

log = logging.getLogger(__name__)


class Destination:
    # The destination of a PSRP message
    CLIENT = 0x00000001
    SERVER = 0x00000002


class MessageType:
    """
    [MS-PSRP] 2.2.1 PowerShell Remoting Protocol Message - MessageType
    https://msdn.microsoft.com/en-us/library/dd303832.aspx

    Identifier of the message contained within a PSRP message
    """

    SESSION_CAPABILITY = 0x00010002
    INIT_RUNSPACEPOOL = 0x00010004
    PUBLIC_KEY = 0x00010005
    ENCRYPTED_SESSION_KEY = 0x00010006
    PUBLIC_KEY_REQUEST = 0x00010007
    CONNECT_RUNSPACEPOOL = 0x00010008
    RUNSPACEPOOL_INIT_DATA = 0x002100B
    RESET_RUNSPACE_STATE = 0x0002100C
    SET_MAX_RUNSPACES = 0x00021002
    SET_MIN_RUNSPACES = 0x00021003
    RUNSPACE_AVAILABILITY = 0x00021004
    RUNSPACEPOOL_STATE = 0x00021005
    CREATE_PIPELINE = 0x00021006
    GET_AVAILABLE_RUNSPACES = 0x00021007
    USER_EVENT = 0x00021008
    APPLICATION_PRIVATE_DATA = 0x00021009
    GET_COMMAND_METADATA = 0x0002100A
    RUNSPACEPOOL_HOST_CALL = 0x00021100
    RUNSPACEPOOL_HOST_RESPONSE = 0x00021101
    PIPELINE_INPUT = 0x00041002
    END_OF_PIPELINE_INPUT = 0x00041003
    PIPELINE_OUTPUT = 0x00041004
    ERROR_RECORD = 0x00041005
    PIPELINE_STATE = 0x00041006
    DEBUG_RECORD = 0x00041007
    VERBOSE_RECORD = 0x00041008
    WARNING_RECORD = 0x00041009
    PROGRESS_RECORD = 0x00041010
    INFORMATION_RECORD = 0x00041011
    PIPELINE_HOST_CALL = 0x00041100
    PIPELINE_HOST_RESPONSE = 0x00041101


_EMPTY_UUID = uuid.UUID(int=0)


def _to_uuid(value: str | uuid.UUID | None) -> uuid.UUID:
    if value is None:
        return _EMPTY_UUID
    if isinstance(value, uuid.UUID):
        return value
    return uuid.UUID(value)


class Message:
    def __init__(
        self,
        destination: int,
        rpid: str | uuid.UUID | None,
        pid: str | uuid.UUID | None,
        data: t.Any,
        serializer: Serializer,
        message_type: int | None = None,
    ):
        """
        [MS-PSRP] 2.2.1 PowerShell Remoting Protocol Message
        https://msdn.microsoft.com/en-us/library/dd303832.aspx

        Used to contain a PSRP message in the structure required by PSRP.

        :param destination: The Destination of the message
        :param rpid: The uuid representation of the RunspacePool
        :param pid: The uuid representation of the PowerShell pipeline
        :param data: The PSRP Message object, or the value itself for a
            message whose body is a value, like a stream record
        :param serializer: The serializer object used to serialize the message
            when packing
        :param message_type: The MessageType, defaults to the MESSAGE_TYPE of
            data. Required if data is a value that does not define it.
        """
        self.destination = destination
        if message_type is None:
            # Every PSRP message class defines MESSAGE_TYPE but the ComplexObject base type does not.
            message_type = t.cast(int, data.MESSAGE_TYPE)
        self.message_type: int = message_type

        self.rpid = _to_uuid(rpid)
        self.pid = _to_uuid(pid)
        self.data = data
        self._serializer = serializer

    def pack(self) -> bytes:
        msg: ET.Element | bytes
        if self.message_type == MessageType.PUBLIC_KEY_REQUEST:
            msg = ET.Element("S")
        elif self.message_type == MessageType.END_OF_PIPELINE_INPUT:
            msg = b""
        elif self.message_type == MessageType.PIPELINE_INPUT:
            pipeline_input = t.cast(PipelineInput, self.data)
            if pipeline_input.data is None:
                # The server rejects <Nil />, a null input object is sent as
                # an empty message like the PowerShell client does.
                msg = b""
            else:
                serialized_input = self._serializer.serialize_value(pipeline_input.data)
                msg = serialized_input if serialized_input is not None else b""
        elif self.message_type in _RECORD_MESSAGE_TYPES:
            serialized_record = self._serializer.serialize_value(self.data)
            msg = serialized_record if serialized_record is not None else b""
        elif self.message_type == MessageType.CONNECT_RUNSPACEPOOL and (
            t.cast(ConnectRunspacePool, self.data).min_runspaces is None
            and t.cast(ConnectRunspacePool, self.data).max_runspaces is None
        ):
            msg = ET.Element("S")
        else:
            serialized_msg = self._serializer.serialize(self.data)
            msg = serialized_msg if serialized_msg is not None else b""

        if not isinstance(msg, bytes):
            message_data = ET.tostring(msg, encoding="utf-8", method="xml")
        else:
            message_data = msg
        if log.isEnabledFor(logging.DEBUG):
            log.debug("Packing PSRP message: %s", message_data.decode())

        data = struct.pack("<I", self.destination)
        data += struct.pack("<I", self.message_type)

        # .NET stores uuids/guids in bytes in the little endian form
        data += self.rpid.bytes_le
        data += self.pid.bytes_le
        data += message_data

        return data

    @staticmethod
    def unpack(
        data: bytes,
        serializer: Serializer,
    ) -> Message:
        destination = struct.unpack("<I", data[0:4])[0]
        message_type = struct.unpack("<I", data[4:8])[0]
        rpid = uuid.UUID(bytes_le=data[8:24])
        pid = uuid.UUID(bytes_le=data[24:40])

        if data[40:43] == b"\xef\xbb\xbf":
            # 40-43 is the UTF-8 BOM which we don't care about
            message_data = data[43:].decode()
        else:
            message_data = data[40:].decode()

        log.debug("Unpacking PSRP message of type %d: %s", message_type, message_data)

        message_obj = _MESSAGE_TYPES[message_type]

        # The body of the pipeline input/output and stream record messages is a
        # value rather than a protocol structure, it is deserialized by the
        # value codec.
        message: t.Any
        if message_type == MessageType.PIPELINE_OUTPUT:
            message = PipelineOutput()
            message.data = serializer.deserialize_value(message_data)
        elif message_type == MessageType.PIPELINE_INPUT:
            message = PipelineInput()
            message.data = serializer.deserialize_value(message_data)
        elif message_type in _RECORD_MESSAGE_TYPES:
            message = serializer.deserialize_value(message_data, ObjectMeta("Obj", object=message_obj))
        elif message_type == MessageType.PUBLIC_KEY_REQUEST:
            message = PublicKeyRequest()
        else:
            message_meta = ObjectMeta("Obj", object=message_obj)
            message = serializer.deserialize(message_data, message_meta)

        return Message(destination, rpid, pid, message, serializer, message_type=message_type)


class SessionCapability(ComplexObject):
    MESSAGE_TYPE = MessageType.SESSION_CAPABILITY

    def __init__(
        self,
        protocol_version: str | None = None,
        ps_version: str | None = None,
        serialization_version: str | None = None,
        time_zone: bytes | None = None,
    ) -> None:
        """
        [MS-PSRP] 2.2.2.1 SESSION_CAPABILITY Message
        https://msdn.microsoft.com/en-us/library/dd340636.aspx

        :param protocol_version: The PSRP version
        :param ps_version: The PowerShell version
        :param serialization_version: The serialization version
        :param time_zone: Time Zone information of the host, should be a byte
            string
        """
        super().__init__()
        self._extended_properties = (
            ("protocol_version", ObjectMeta("Version", name="protocolversion")),
            ("ps_version", ObjectMeta("Version", name="PSVersion")),
            ("serialization_version", ObjectMeta("Version", name="SerializationVersion")),
            ("time_zone", ObjectMeta("BA", name="TimeZone", optional=True)),
        )
        self.protocol_version = protocol_version
        self.ps_version = ps_version
        self.serialization_version = serialization_version
        self.time_zone = time_zone


class InitRunspacePool(ComplexObject):
    MESSAGE_TYPE = MessageType.INIT_RUNSPACEPOOL

    def __init__(
        self,
        min_runspaces: int | None = None,
        max_runspaces: int | None = None,
        thread_options: PSThreadOptions | None = None,
        apartment_state: ApartmentState | None = None,
        host_info: HostInfo | None = None,
        application_arguments: dict[str, t.Any] | None = None,
    ) -> None:
        """
        [MS-PSRP] 2.2.2.2 INIT_RUNSPACEPOOL Message
        https://msdn.microsoft.com/en-us/library/dd359645.aspx

        :param min_runspaces: The minimum number of runspaces in the pool
        :param max_runspaces: The maximum number of runspaces in the pool
        :param thread_options: Thread options provided by the higher layer
        :param apartment_state: Apartment state provided by the higher layer
        :param host_info: The client's HostInfo details
        :param application_arguments: Application arguments provided by a
            higher layer, stored in the $PSSenderInfo variable in the pool
        """
        super().__init__()
        self._extended_properties = (
            ("min_runspaces", ObjectMeta("I32", name="MinRunspaces")),
            ("max_runspaces", ObjectMeta("I32", name="MaxRunspaces")),
            ("thread_options", ObjectMeta("Obj", name="PSThreadOptions", object=PSThreadOptions)),
            ("apartment_state", ObjectMeta("Obj", name="ApartmentState", object=ApartmentState)),
            ("host_info", ObjectMeta("Obj", name="HostInfo", object=HostInfo)),
            (
                "application_arguments",
                ValueMeta(
                    name="ApplicationArguments",
                    legacy_meta=DictionaryMeta(
                        name="ApplicationArguments",
                        dict_types=[
                            "System.Management.Automation.PSPrimitiveDictionary",
                            "System.Collections.Hashtable",
                            "System.Object",
                        ],
                    ),
                ),
            ),
        )
        self.min_runspaces = min_runspaces
        self.max_runspaces = max_runspaces
        self.thread_options = thread_options
        self.apartment_state = apartment_state
        self.host_info = host_info
        self.application_arguments = application_arguments


class PublicKey(ComplexObject):
    MESSAGE_TYPE = MessageType.PUBLIC_KEY

    def __init__(
        self,
        public_key: str | None = None,
    ) -> None:
        """
        [MS-PSRP] 2.2.2.3 PUBLIC_KEY Message
        https://msdn.microsoft.com/en-us/library/dd644859.aspx

        :param public_key: The Base64 encoding of the public key in the PKCS1
            format.
        """
        super().__init__()
        self._extended_properties = (("public_key", ObjectMeta("S", name="PublicKey")),)
        self.public_key = public_key


class EncryptedSessionKey(ComplexObject):
    MESSAGE_TYPE = MessageType.ENCRYPTED_SESSION_KEY

    def __init__(self, session_key: str | None = None) -> None:
        """
        [MS-PSRP] 2.2.2.4 ENCRYPTED_SESSION_KEY Message
        https://msdn.microsoft.com/en-us/library/dd644930.aspx

        :param session_key: The 256-bit key for AES encryption that has been
            encrypted using the public key from the PUBLIC_KEY message using
            the RSAES-PKCS-v1_5 encryption scheme and then Base64 formatted.
        """
        super().__init__()
        self._extended_properties = (("session_key", ObjectMeta("S", name="EncryptedSessionKey")),)
        self.session_key = session_key


class PublicKeyRequest:
    MESSAGE_TYPE = MessageType.PUBLIC_KEY_REQUEST

    def __init__(self) -> None:
        """
        [MS-PSRP] 2.2.2.5 PUBLIC_KEY_REQUEST Message
        https://msdn.microsoft.com/en-us/library/dd644906.aspx
        """
        super().__init__()


class SetMaxRunspaces(ComplexObject):
    MESSAGE_TYPE = MessageType.SET_MAX_RUNSPACES

    def __init__(
        self,
        max_runspaces: int | None = None,
        ci: int | None = None,
    ) -> None:
        """
        [MS-PSRP] 2.2.2.6 SET_MAX_RUNSPACES Message
        https://msdn.microsoft.com/en-us/library/dd304870.aspx

        :param max_runspaces: The maximum number of runspaces
        :param ci: The ci identifier for the CI table
        """
        super().__init__()
        self._extended_properties = (
            ("max_runspaces", ObjectMeta("I32", name="MaxRunspaces")),
            ("ci", ObjectMeta("I64", name="CI")),
        )
        self.max_runspaces = max_runspaces
        self.ci = ci


class SetMinRunspaces(ComplexObject):
    MESSAGE_TYPE = MessageType.SET_MIN_RUNSPACES

    def __init__(
        self,
        min_runspaces: int | None = None,
        ci: int | None = None,
    ) -> None:
        """
        [MS-PSRP] 2.2.2.7 SET_MIN_RUNSPACES Message
        https://msdn.microsoft.com/en-us/library/dd340570.aspx

        :param max_runspaces: The minimum number of runspaces
        :param ci: The ci identifier for the CI table
        """
        super().__init__()
        self._extended_properties = (
            ("min_runspaces", ObjectMeta("I32", name="MinRunspaces")),
            ("ci", ObjectMeta("I64", name="CI")),
        )
        self.min_runspaces = min_runspaces
        self.ci = ci


class RunspaceAvailability(ComplexObject):
    MESSAGE_TYPE = MessageType.RUNSPACE_AVAILABILITY

    def __init__(self, response: bool | int | None = None, ci: int | None = None) -> None:
        """
        [MS-PSRP] 2.2.2.8 RUNSPACE_AVAILABILITY Message
        https://msdn.microsoft.com/en-us/library/dd359229.aspx

        :param response: The response from the server
        :param ci: The ci identifier for the CI table
        """
        super().__init__()
        self._extended_properties = (
            ("response", ObjectMeta(name="SetMinMaxRunspacesResponse")),
            ("ci", ObjectMeta("I64", name="ci")),
        )
        self.response = response
        self.ci = ci


class RunspacePoolStateMessage(ComplexObject):
    MESSAGE_TYPE = MessageType.RUNSPACEPOOL_STATE

    def __init__(self, state: int | None = None, error_record: ErrorRecord | None = None) -> None:
        """
        [MS-PSRP] 2.2.2.9 RUNSPACEPOOL_STATE Message
        https://msdn.microsoft.com/en-us/library/dd303020.aspx

        :param state: The state of the runspace pool
        :param error_record:
        """
        super().__init__()
        self._extended_properties = (
            ("state", ObjectMeta("I32", name="RunspaceState")),
            (
                "error_record",
                ValueMeta(
                    name="ExceptionAsErrorRecord",
                    optional=True,
                    legacy_meta=ObjectMeta("Obj", name="ExceptionAsErrorRecord", optional=True, object=ErrorRecord),
                ),
            ),
        )
        self.state = state
        self.error_record = error_record


class CreatePipeline(ComplexObject):
    MESSAGE_TYPE = MessageType.CREATE_PIPELINE

    def __init__(
        self,
        no_input: bool | None = None,
        apartment_state: ApartmentState | None = None,
        remote_stream_options: RemoteStreamOptions | None = None,
        add_to_history: bool | None = None,
        host_info: HostInfo | None = None,
        pipeline: Pipeline | None = None,
        is_nested: bool | None = None,
    ) -> None:
        """
        [MS-PSRP] 2.2.2.10 CREATE_PIPELINE Message
        https://msdn.microsoft.com/en-us/library/dd340567.aspx

        :param no_input: Whether the pipeline will take input
        :param apartment_state: The ApartmentState of the pipeline
        :param remote_stream_options: The RemoteStreamOptions of the pipeline
        :param add_to_history: Whether to add the pipeline being execute to
            the history field of the runspace
        :param host_info: The HostInformation of the pipeline
        :param pipeline: The PowerShell object to create
        :param is_nested: Whether the pipeline is run in nested or
            steppable mode
        """
        super().__init__()
        self._extended_properties = (
            ("no_input", ObjectMeta("B", name="NoInput")),
            ("apartment_state", ObjectMeta("Obj", name="ApartmentState", object=ApartmentState)),
            ("remote_stream_options", ObjectMeta("Obj", name="RemoteStreamOptions", object=RemoteStreamOptions)),
            ("add_to_history", ObjectMeta("B", name="AddToHistory")),
            ("host_info", ObjectMeta("Obj", name="HostInfo", object=HostInfo)),
            ("pipeline", ObjectMeta("Obj", name="PowerShell", object=Pipeline)),
            ("is_nested", ObjectMeta("B", name="IsNested")),
        )

        self.no_input = no_input
        self.apartment_state = apartment_state
        self.remote_stream_options = remote_stream_options
        self.add_to_history = add_to_history
        self.host_info = host_info
        self.pipeline = pipeline
        self.is_nested = is_nested


class GetAvailableRunspaces(ComplexObject):
    MESSAGE_TYPE = MessageType.GET_AVAILABLE_RUNSPACES

    def __init__(
        self,
        ci: int | None = None,
    ) -> None:
        """
        [MS-PSRP] 2.2.2.11 GET_AVAILABLE_RUNSPACES Message
        https://msdn.microsoft.com/en-us/library/dd357512.aspx

        :param ci: The ci identifier for the CI table
        """
        super().__init__()
        self._extended_properties = (("ci", ObjectMeta("I64", name="ci")),)
        self.ci = ci


class UserEvent(ComplexObject):
    MESSAGE_TYPE = MessageType.USER_EVENT

    def __init__(
        self,
        event_id: int | None = None,
        source_id: str | None = None,
        time: str | None = None,
        sender: t.Any = None,
        args: t.Any = None,
        data: t.Any = None,
        computer: str | None = None,
        runspace_id: uuid.UUID | None = None,
    ) -> None:
        """
        [MS-PSRP] 2.2.2.12 USER_EVENT Message
        https://msdn.microsoft.com/en-us/library/dd359395.aspx

        :param event_id:
        :param source_id:
        :param time:
        :param sender:
        :param args:
        :param data:
        :param computer:
        :param runspace_id:
        """
        super().__init__()
        self._extended_properties = (
            ("event_id", ObjectMeta("I32", name="PSEventArgs.EventIdentifier")),
            ("source_id", ObjectMeta("S", name="PSEventArgs.SourceIdentifier")),
            ("time", ObjectMeta("DT", name="PSEventArgs.TimeGenerated")),
            ("sender", ValueMeta(name="PSEventArgs.Sender")),
            ("args", ValueMeta(name="PSEventArgs.SourceArgs")),
            ("data", ValueMeta(name="PSEventArgs.MessageData")),
            ("computer", ObjectMeta("S", name="PSEventArgs.ComputerName")),
            ("runspace_id", ObjectMeta("G", name="PSEventArgs.RunspaceId")),
        )
        self.event_id = event_id
        self.source_id = source_id
        self.time = time
        self.sender = sender
        self.args = args
        self.data = data
        self.computer = computer
        self.runspace_id = runspace_id


class ApplicationPrivateData(ComplexObject):
    MESSAGE_TYPE = MessageType.APPLICATION_PRIVATE_DATA

    def __init__(self, data: dict[str, t.Any] | None = None) -> None:
        """
        [MS-PSRP] 2.2.2.13 APPLICATION_PRIVATE_DATA Message
        https://msdn.microsoft.com/en-us/library/dd644934.aspx

        :param data: A dict that contains data to sent to the PowerShell layer
        """
        super().__init__()
        self._extended_properties = (
            (
                "data",
                ValueMeta(name="ApplicationPrivateData", legacy_meta=DictionaryMeta(name="ApplicationPrivateData")),
            ),
        )
        self.data = data


class GetCommandMetadata(ComplexObject):
    MESSAGE_TYPE = MessageType.GET_COMMAND_METADATA

    def __init__(
        self,
        names: list[str] | None = None,
        command_type: int | None = None,
        namespace: list[str] | None = None,
        argument_list: list[t.Any] | None = None,
    ) -> None:
        """
        [MS-PSRP] 2.2.2.14 GET_COMMAND_METADATA Message
        https://msdn.microsoft.com/en-us/library/ee175985.aspx

        :param names:
        :param command_type:
        :param namespace:
        :param argument_list:
        """
        super().__init__()
        self._extended_properties = (
            (
                "names",
                ListMeta(
                    name="Name",
                    list_value_meta=ObjectMeta("S"),
                    list_types=["System.String[]", "System.Array", "System.Object"],
                ),
            ),
            ("command_type", ObjectMeta(name="CommandType", object=CommandType)),
            ("namespace", ObjectMeta(name="Namespace")),
            ("argument_list", ValueMeta(name="ArgumentList", legacy_meta=ListMeta(name="ArgumentList"))),
        )
        self.names = names
        self.command_type = command_type
        self.namespace = namespace
        self.argument_list = argument_list


class RunspacePoolHostCall(ComplexObject):
    MESSAGE_TYPE = MessageType.RUNSPACEPOOL_HOST_CALL

    def __init__(
        self,
        ci: int | None = None,
        mi: HostMethodIdentifier | None = None,
        mp: list[t.Any] | None = None,
    ) -> None:
        """
        [MS-PSRP] 2.2.2.15 RUNSPACE_HOST_CALL Message
        https://msdn.microsoft.com/en-us/library/dd340830.aspx

        :param ci:
        :param mi:
        :param mp:
        """
        super().__init__()
        self._extended_properties = (
            ("ci", ObjectMeta("I64", name="ci")),
            ("mi", ObjectMeta("Obj", name="mi", object=HostMethodIdentifier)),
            # The args are a protocol defined list but each arg is a value.
            ("mp", ListMeta(name="mp", list_value_meta=ValueMeta())),
        )
        self.ci = ci
        self.mi = mi
        self.mp = mp


class RunspacePoolHostResponse(ComplexObject):
    MESSAGE_TYPE = MessageType.RUNSPACEPOOL_HOST_RESPONSE

    def __init__(
        self,
        ci: int | None = None,
        mi: HostMethodIdentifier | None = None,
        mr: t.Any = None,
        me: ErrorRecord | None = None,
    ) -> None:
        """
        [MS-PSRP] 2.2.2.16 RUNSPACEPOOL_HOST_RESPONSE Message
        https://msdn.microsoft.com/en-us/library/dd358453.aspx

        :param ci:
        :param mi:
        :param mr:
        :param me:
        """
        super().__init__()
        self._extended_properties = (
            ("ci", ObjectMeta("I64", name="ci")),
            ("mi", ObjectMeta("Obj", name="mi", object=HostMethodIdentifier)),
            ("mr", ValueMeta(name="mr")),
            (
                "me",
                ValueMeta(
                    name="me",
                    optional=True,
                    legacy_meta=ObjectMeta("Obj", name="me", object=ErrorRecord, optional=True),
                ),
            ),
        )
        self.ci = ci
        self.mi = mi
        self.mr = mr
        self.me = me


class PipelineInput(ComplexObject):
    MESSAGE_TYPE = MessageType.PIPELINE_INPUT

    def __init__(
        self,
        data: t.Any = None,
    ) -> None:
        """
        [MS-PSRP] 2.2.2.17 PIPELINE_INPUT Message
        https://msdn.microsoft.com/en-us/library/dd340525.aspx

        :param data: The data to serialize and send as the input
        """
        super().__init__()
        self.data = data


class EndOfPipelineInput(ComplexObject):
    MESSAGE_TYPE = MessageType.END_OF_PIPELINE_INPUT

    def __init__(self) -> None:
        """
        [MS-PSRP] 2.2.2.18 END_OF_PIPELINE_INPUT Message
        https://msdn.microsoft.com/en-us/library/dd342785.aspx
        """
        super().__init__()


class PipelineOutput:
    MESSAGE_TYPE = MessageType.PIPELINE_OUTPUT

    def __init__(
        self,
        data: t.Any = None,
    ) -> None:
        """
        [MS-PSRP] 2.2.2.19 PIPELINE_OUTPUT Message
        https://msdn.microsoft.com/en-us/library/dd357371.aspx
        """
        super().__init__()
        self.data = data


class ErrorRecordMessage(ErrorRecord):
    MESSAGE_TYPE = MessageType.ERROR_RECORD

    def __init__(self, **kwargs: t.Any) -> None:
        """
        [MS-PSRP] 2.2.2.20 ERROR_RECORD Message
        https://msdn.microsoft.com/en-us/library/dd342423.aspx

        :param kwargs:
        """
        super().__init__(**kwargs)


class PipelineState(ComplexObject):
    MESSAGE_TYPE = MessageType.PIPELINE_STATE

    def __init__(self, state: int | None = None, error_record: ErrorRecordMessage | None = None) -> None:
        """
        [MS-PSRP] 2.2.2.21 PIPELINE_STATE Message
        https://msdn.microsoft.com/en-us/library/dd304923.aspx

        :param state: The state of the pipeline
        :param error_record:
        """
        super().__init__()
        self._extended_properties = (
            ("state", ObjectMeta("I32", name="PipelineState")),
            (
                "error_record",
                ValueMeta(
                    name="ExceptionAsErrorRecord",
                    optional=True,
                    legacy_meta=ObjectMeta("Obj", name="ExceptionAsErrorRecord", optional=True),
                ),
            ),
        )
        self.state = state
        self.error_record = error_record


class DebugRecord(InformationalRecord):
    MESSAGE_TYPE = MessageType.DEBUG_RECORD

    def __init__(self, **kwargs: t.Any) -> None:
        """
        [MS-PSRP] 2.2.2.22 DEBUG_RECORD Message
        https://msdn.microsoft.com/en-us/library/dd340758.aspx
        """
        super().__init__(**kwargs)
        self._types.insert(0, "System.Management.Automation.DebugRecord")


class VerboseRecord(InformationalRecord):
    MESSAGE_TYPE = MessageType.VERBOSE_RECORD

    def __init__(self, **kwargs: t.Any) -> None:
        """
        [MS-PSRP] 2.2.2.23 VERBOSE_RECORD Message
        https://msdn.microsoft.com/en-us/library/dd342930.aspx
        """
        super().__init__(**kwargs)
        self._types.insert(0, "System.Management.Automation.VerboseRecord")


class WarningRecord(InformationalRecord):
    MESSAGE_TYPE = MessageType.WARNING_RECORD

    def __init__(self, **kwargs: t.Any) -> None:
        """
        [MS-PSRP] 2.2.2.24 WARNING_RECORD Message
        https://msdn.microsoft.com/en-us/library/dd303590.aspx
        """
        super().__init__(**kwargs)
        self._types.insert(0, "System.Management.Automation.WarningRecord")


class ProgressRecord(ComplexObject):
    MESSAGE_TYPE = MessageType.PROGRESS_RECORD

    def __init__(
        self,
        activity: str | None = None,
        activity_id: int | None = None,
        description: str | None = None,
        current_operation: str | None = None,
        parent_activity_id: int | None = None,
        percent_complete: int | None = None,
        progress_type: ProgressRecordType | None = None,
        seconds_remaining: int | None = None,
    ) -> None:
        """
        [MS-PSRP] 2.2.2.25 PROGRESS_RECORD Message
        https://msdn.microsoft.com/en-us/library/dd340751.aspx

        :param kwargs:
        """
        super().__init__()
        self._extended_properties = (
            ("activity", ObjectMeta("S", name="Activity")),
            ("activity_id", ObjectMeta("I32", name="ActivityId")),
            ("description", ObjectMeta("S", name="StatusDescription")),
            ("current_operation", ObjectMeta("S", name="CurrentOperation")),
            ("parent_activity_id", ObjectMeta("I32", name="ParentActivityId")),
            ("percent_complete", ObjectMeta("I32", name="PercentComplete")),
            ("progress_type", ObjectMeta("Obj", name="Type", object=ProgressRecordType)),
            ("seconds_remaining", ObjectMeta("I32", name="SecondsRemaining")),
        )
        self.activity = activity
        self.activity_id = activity_id
        self.description = description
        self.current_operation = current_operation
        self.parent_activity_id = parent_activity_id
        self.percent_complete = percent_complete
        self.progress_type = progress_type
        self.seconds_remaining = seconds_remaining


class InformationRecord(ComplexObject):
    MESSAGE_TYPE = MessageType.INFORMATION_RECORD

    def __init__(
        self,
        message_data: t.Any = None,
        source: str | None = None,
        time_generated: str | None = None,
        tags: list[str] | None = None,
        user: str | None = None,
        computer: str | None = None,
        pid: int | None = None,
        native_thread_id: int | None = None,
        managed_thread_id: int | None = None,
        write_information_stream: bool | None = None,
    ) -> None:
        """
        [MS-PSRP] 2.2.2.26 INFORMATION_RECORD Message
        https://msdn.microsoft.com/en-us/library/mt224023.aspx

        Only in protocol_version 2.3 and above

        :param kwargs:
        """
        super().__init__()
        self._types = ["System.Management.Automation.InformationRecord", "System.Object"]
        self._extended_properties = (
            ("message_data", ObjectMeta(name="MessageData")),
            ("source", ObjectMeta("S", name="Source")),
            ("time_generated", ObjectMeta("DT", name="TimeGenerated")),
            ("tags", ListMeta(name="Tags", list_value_meta=ObjectMeta("S"))),
            ("user", ObjectMeta("S", name="User")),
            ("computer", ObjectMeta("S", name="Computer")),
            ("pid", ObjectMeta("U32", name="ProcessId")),
            ("native_thread_id", ObjectMeta("U32", name="NativeThreadId")),
            ("managed_thread_id", ObjectMeta("U32", name="ManagedThreadId")),
            ("write_information_stream", ObjectMeta("B", name="WriteInformationStream", optional=True)),
        )
        self.message_data = message_data
        self.source = source
        self.time_generated = time_generated
        self.tags = tags
        self.user = user
        self.computer = computer
        self.pid = pid
        self.native_thread_id = native_thread_id
        self.managed_thread_id = managed_thread_id
        self.write_information_stream = write_information_stream


class PipelineHostCall(RunspacePoolHostCall):
    MESSAGE_TYPE = MessageType.PIPELINE_HOST_CALL
    """
    [MS-PSRP] 2.2.2.27 PIPELINE_HOST_CALL Message
    https://msdn.microsoft.com/en-us/library/dd356915.aspx
    """


class PipelineHostResponse(RunspacePoolHostResponse):
    MESSAGE_TYPE = MessageType.PIPELINE_HOST_RESPONSE
    """
    [MS-PSRP] 2.2.2.28 PIPELINE_HOST_RESPONSE Message
    https://msdn.microsoft.com/en-us/library/dd306168.aspx
    """


class ConnectRunspacePool(ComplexObject):
    MESSAGE_TYPE = MessageType.CONNECT_RUNSPACEPOOL

    def __init__(
        self,
        min_runspaces: int | None = None,
        max_runspaces: int | None = None,
    ) -> None:
        """
        [MS-PSRP] 2.2.2.29 CONNECT_RUNSPACEPOOL Message
        https://msdn.microsoft.com/en-us/library/hh537460.aspx

        :param min_runspaces:
        :param max_runspaces:
        """
        super().__init__()
        self._extended_properties = (
            ("min_runspaces", ObjectMeta("I32", name="MinRunspaces", optional=True)),
            ("max_runspaces", ObjectMeta("I32", name="MaxRunspaces", optional=True)),
        )
        self.min_runspaces = min_runspaces
        self.max_runspaces = max_runspaces


class RunspacePoolInitData(ComplexObject):
    MESSAGE_TYPE = MessageType.RUNSPACEPOOL_INIT_DATA

    def __init__(self, min_runspaces: int | None = None, max_runspaces: int | None = None) -> None:
        """
        [MS-PSRP] 2.2.2.30 RUNSPACEPOOL_INIT_DATA Message
        https://msdn.microsoft.com/en-us/library/hh537788.aspx

        :param min_runspaces:
        :param max_runspaces:
        """
        super().__init__()
        self._extended_properties = (
            ("min_runspaces", ObjectMeta("I32", name="MinRunspaces")),
            ("max_runspaces", ObjectMeta("I32", name="MaxRunspaces")),
        )
        self.min_runspaces = min_runspaces
        self.max_runspaces = max_runspaces


class ResetRunspaceState(ComplexObject):
    MESSAGE_TYPE = MessageType.RESET_RUNSPACE_STATE

    def __init__(
        self,
        ci: int | None = None,
    ) -> None:
        """
        [MS-PSRP] 2.2.2.31 RESET_RUNSPACE_STATE Message
        https://msdn.microsoft.com/en-us/library/mt224027.aspx

        :param ci: The call identifier
        """
        super().__init__()
        self._extended_properties = (("ci", ObjectMeta("I64", name="ci")),)
        self.ci = ci


# The messages whose body is a stream record value.
_RECORD_MESSAGE_TYPES = frozenset(
    (
        MessageType.ERROR_RECORD,
        MessageType.DEBUG_RECORD,
        MessageType.VERBOSE_RECORD,
        MessageType.WARNING_RECORD,
        MessageType.PROGRESS_RECORD,
        MessageType.INFORMATION_RECORD,
    )
)

_MESSAGE_TYPES: dict[int, type[ComplexObject | PipelineOutput | PublicKeyRequest]] = {
    MessageType.SESSION_CAPABILITY: SessionCapability,
    MessageType.INIT_RUNSPACEPOOL: InitRunspacePool,
    MessageType.PUBLIC_KEY: PublicKey,
    MessageType.ENCRYPTED_SESSION_KEY: EncryptedSessionKey,
    MessageType.PUBLIC_KEY_REQUEST: PublicKeyRequest,
    MessageType.SET_MAX_RUNSPACES: SetMaxRunspaces,
    MessageType.SET_MIN_RUNSPACES: SetMinRunspaces,
    MessageType.RUNSPACE_AVAILABILITY: RunspaceAvailability,
    MessageType.RUNSPACEPOOL_STATE: RunspacePoolStateMessage,
    MessageType.CREATE_PIPELINE: CreatePipeline,
    MessageType.GET_AVAILABLE_RUNSPACES: GetAvailableRunspaces,
    MessageType.USER_EVENT: UserEvent,
    MessageType.APPLICATION_PRIVATE_DATA: ApplicationPrivateData,
    MessageType.GET_COMMAND_METADATA: GetCommandMetadata,
    MessageType.RUNSPACEPOOL_HOST_CALL: RunspacePoolHostCall,
    MessageType.RUNSPACEPOOL_HOST_RESPONSE: RunspacePoolHostResponse,
    MessageType.PIPELINE_INPUT: PipelineInput,
    MessageType.END_OF_PIPELINE_INPUT: EndOfPipelineInput,
    MessageType.PIPELINE_OUTPUT: PipelineOutput,
    MessageType.ERROR_RECORD: ErrorRecordMessage,
    MessageType.PIPELINE_STATE: PipelineState,
    MessageType.DEBUG_RECORD: DebugRecord,
    MessageType.VERBOSE_RECORD: VerboseRecord,
    MessageType.WARNING_RECORD: WarningRecord,
    MessageType.PROGRESS_RECORD: ProgressRecord,
    MessageType.INFORMATION_RECORD: InformationRecord,
    MessageType.PIPELINE_HOST_CALL: PipelineHostCall,
    MessageType.PIPELINE_HOST_RESPONSE: PipelineHostResponse,
    MessageType.CONNECT_RUNSPACEPOOL: ConnectRunspacePool,
    MessageType.RUNSPACEPOOL_INIT_DATA: RunspacePoolInitData,
    MessageType.RESET_RUNSPACE_STATE: ResetRunspaceState,
}
