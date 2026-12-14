# Copyright: (c) 2026, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

"""The CLIXML document model shared by every serializer.

A CLIXML document is read into, and written from, a small tree of Clixml*
nodes. The nodes describe what the document contains, a PSObject's type names,
ToString, base value and properties, without any of the encoding details. The
reader and writer own the encoding: the RefId of an object and the
``<Ref>``/``<TNRef>`` reuse, the ``_xHHHH_`` string escaping and the text form
of each primitive value. Their reference state only lives for the one document
being read or written.

An object written more than once in a document is the same ClixmlObject
instance, the writer writes it once and uses a ``<Ref>`` for any later
occurrence. The reader returns the same instance for a ``<Ref>`` so shared
objects, including cycles, survive a round trip.

The layout follows the PowerShell serializer, an ``<Obj>`` is a PSObject with
at most one base value which is a primitive, a container or another PSObject.
"""

from __future__ import annotations

import base64
import binascii
import dataclasses
import datetime
import decimal
import functools
import math
import re
import typing as t
import uuid
import xml.etree.ElementTree as ET

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7

from pypsrp.exceptions import SerializationError

# A string escape sequence _xHHHH_ for a UTF-16 code unit, the x and hex digits
# are case insensitive like .NET's XmlConvert.DecodeName which PowerShell uses
# when deserializing a string. DecodeName also accepts an 8 digit code point
# form but PowerShell never produces it so it is not decoded.
_STRING_DESERIAL_ESCAPE = re.compile(r"_[Xx]([0-9A-Fa-f]{4})_")

# _x starts an escape sequence so a literal _x or _X is escaped as _x005F_x.
# MS-PSRP does not state this but the decoder is case insensitive.
_STRING_SERIAL_ESCAPE_ESCAPE = re.compile("_([Xx])")

# C0, C1, lone surrogates and chars that are a surrogate pair in UTF-16, these
# are escaped as _xHHHH_ for each UTF-16 code unit.
_STRING_SERIAL_ESCAPE = re.compile("[\u0000-\u001f\u007f-\u009f\ud800-\udfff\U00010000-\U0010ffff]")
_SURROGATE = re.compile("[\ud800-\udfff]")

# The primitive tags whose value is a string written with _xHHHH_ escaping.
_STRING_TAGS = frozenset(("S", "URI", "XD", "SBK"))

# The primitive tags whose value is an int.
_INTEGER_TAGS = frozenset(("By", "SB", "U16", "I16", "U32", "I32", "U64", "I64"))

# The primitive tags whose value is kept as the text PowerShell wrote as there
# is no Python type that holds it without loss, i.e. a DateTime has 100ns
# precision.
_LEXICAL_TAGS = frozenset(("DT", "TS", "Version"))

_PRIMITIVE_TAGS = _STRING_TAGS | _INTEGER_TAGS | _LEXICAL_TAGS | {"C", "B", "Sg", "Db", "D", "BA", "G", "SS", "PR"}

_LIST_TAGS = frozenset(("LST", "IE", "QUE", "STK"))


class SessionCipher(t.Protocol):
    """Encrypts the value of a SecureString with the session key."""

    def encrypt(self, data: bytes) -> bytes:
        """Encrypt the UTF-16-LE bytes of a SecureString value."""
        ...

    def decrypt(self, data: bytes) -> bytes:
        """Decrypt a SecureString value to its UTF-16-LE bytes."""
        ...


class AesSessionCipher:
    def __init__(self, key: bytes) -> None:
        """
        The session key cipher negotiated by the PSRP key exchange. PSRP uses
        AES-256-CBC with a zero IV and PKCS7 padding.

        :param key: The decrypted session key
        """
        iv = b"\x00" * 16  # PSRP doesn't use an IV
        algorithm = algorithms.AES(key)
        self._block_size = algorithm.block_size
        self._cipher = Cipher(algorithm, modes.CBC(iv))

    def encrypt(self, data: bytes) -> bytes:
        padder = PKCS7(self._block_size).padder()
        padded_data = padder.update(data) + padder.finalize()

        encryptor = self._cipher.encryptor()
        return encryptor.update(padded_data) + encryptor.finalize()

    def decrypt(self, data: bytes) -> bytes:
        decryptor = self._cipher.decryptor()
        decrypted_bytes = decryptor.update(data) + decryptor.finalize()

        unpadder = PKCS7(self._block_size).unpadder()
        return unpadder.update(decrypted_bytes) + unpadder.finalize()


@dataclasses.dataclass(frozen=True)
class ClixmlProgressRecord:
    """The value of a ``<PR>`` ProgressRecord primitive."""

    activity: str
    activity_id: int
    current_operation: str | None
    parent_activity_id: int
    percent_complete: int
    record_type: str
    seconds_remaining: int
    status_description: str


@dataclasses.dataclass(frozen=True)
class ClixmlPrimitive:
    """A primitive value like ``<S>`` or ``<I32>``.

    The value for each tag is:

    * ``S``, ``URI``, ``XD``, ``SBK``: the unescaped str
    * ``C``: a str of 1 char, a UTF-16 code unit
    * ``B``: bool
    * ``By``, ``SB``, ``U16``, ``I16``, ``U32``, ``I32``, ``U64``, ``I64``: int
    * ``Sg``, ``Db``: float
    * ``D``: decimal.Decimal
    * ``BA``: bytes
    * ``G``: uuid.UUID
    * ``DT``, ``TS``, ``Version``: the str PowerShell wrote
    * ``SS``: the encrypted bytes, see encrypt_secure_string
    * ``PR``: ClixmlProgressRecord

    A PowerShell primitive is never a reference so equal primitives are
    interchangeable.
    """

    tag: str
    value: t.Any


@dataclasses.dataclass(eq=False)
class ClixmlList:
    """The list base value of an object, ``<LST>``, ``<IE>``, ``<QUE>`` or ``<STK>``.

    The entries of a ``<STK>`` are from the top of the stack down.
    """

    tag: str
    items: list[ClixmlValue] = dataclasses.field(default_factory=list)


@dataclasses.dataclass(eq=False)
class ClixmlDict:
    """The dictionary base value of an object, ``<DCT>``."""

    entries: list[tuple[ClixmlValue, ClixmlValue]] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class ClixmlMemberSet:
    """A nested ``<MS N="name">`` member set inside the extended members."""

    members: dict[str, ClixmlValue | ClixmlMemberSet] = dataclasses.field(default_factory=dict)

    # The element the member set was read from, only for the LegacyValueCodec.
    _source: ET.Element | None = dataclasses.field(default=None, repr=False, compare=False)


@dataclasses.dataclass(eq=False)
class ClixmlObject:
    """A PSObject, ``<Obj>``.

    The identity of the instance is meaningful, the same instance written more
    than once in a document is a ``<Ref>`` to the first.
    """

    type_names: list[str] = dataclasses.field(default_factory=list)
    to_string: str | None = None
    # The ImmediateBaseObject, None for a property bag like a PSCustomObject.
    base: ClixmlPrimitive | ClixmlObject | ClixmlList | ClixmlDict | None = None
    # <Props>
    adapted: dict[str, ClixmlValue] = dataclasses.field(default_factory=dict)
    # <MS>
    extended: dict[str, ClixmlValue | ClixmlMemberSet] = dataclasses.field(default_factory=dict)

    # The XML the object was read from, the element or the whole document
    # string for the top level object. This is only for the LegacyValueCodec
    # which exposes the original XML.
    _source: ET.Element | str | None = dataclasses.field(default=None, repr=False, compare=False)


# The value of a property, list entry or message, None is <Nil />.
ClixmlValue = ClixmlObject | ClixmlPrimitive | None

# Anything the reader can return for an element, a container or member set is
# only valid as part of an object but the legacy serializer reads them alone.
ClixmlNode = ClixmlObject | ClixmlPrimitive | ClixmlList | ClixmlDict | ClixmlMemberSet | None


def read_clixml(data: str | ET.Element) -> ClixmlValue:
    """Read a CLIXML value.

    :param data: The XML string or element of the value
    :return: The value read
    """
    node = _ClixmlReader().read_node(data)
    if isinstance(node, (ClixmlList, ClixmlDict, ClixmlMemberSet)):
        raise SerializationError("A CLIXML %s element is only valid inside an object" % type(node).__name__)

    return node


def write_clixml(value: ClixmlNode) -> str:
    """Write a CLIXML value.

    :param value: The value to write
    :return: The XML string of the value
    """
    return ET.tostring(write_clixml_element(value), encoding="unicode")


def write_clixml_element(value: ClixmlNode, name: str | None = None) -> ET.Element:
    """Write a CLIXML value as an XML element.

    :param value: The value to write
    :param name: The property name to set as the N attribute
    :return: The XML element of the value
    """
    return _ClixmlWriter().write(value, name)


class _ClixmlReader:
    def __init__(self) -> None:
        # The reference state of the document being read.
        self._objects: dict[str, ClixmlObject] = {}
        self._type_names: dict[str, list[str]] = {}

    def read_node(self, data: str | ET.Element) -> ClixmlNode:
        source: str | None = None
        if isinstance(data, str):
            source = data
            data = ET.fromstring(data)

        node = self._read(data)
        if source is not None and isinstance(node, ClixmlObject):
            node._source = source

        return node

    def _read(self, element: ET.Element) -> ClixmlNode:
        tag = _local_name(element.tag)

        if tag == "Nil":
            return None

        elif tag == "Ref":
            ref_id = element.attrib.get("RefId")
            obj = self._objects.get(ref_id) if ref_id is not None else None
            if obj is None:
                raise SerializationError("Invalid CLIXML Ref RefId '%s'" % ref_id)
            return obj

        elif tag == "Obj":
            return self._read_object(element)

        elif tag in _PRIMITIVE_TAGS:
            return ClixmlPrimitive(tag, self._read_primitive_value(tag, element))

        elif tag in _LIST_TAGS:
            return ClixmlList(tag, [t.cast(ClixmlValue, self._read(e)) for e in element])

        elif tag == "DCT":
            return self._read_dict(element)

        elif tag == "MS":
            return self._read_member_set(element)

        else:
            raise SerializationError("Unknown CLIXML element '%s'" % tag)

    def _read_object(self, element: ET.Element) -> ClixmlObject:
        obj = ClixmlObject(_source=element)

        # The object is registered before its children are read so a <Ref>
        # inside it can point to it.
        ref_id = element.attrib.get("RefId")
        if ref_id is not None:
            self._objects[ref_id] = obj

        for child in element:
            tag = _local_name(child.tag)
            if tag == "TN":
                obj.type_names = [deserialize_string(t.text) for t in child]
                tn_ref_id = child.attrib.get("RefId")
                if tn_ref_id is not None:
                    self._type_names[tn_ref_id] = obj.type_names

            elif tag == "TNRef":
                tn_ref_id = child.attrib.get("RefId", "")
                type_names = self._type_names.get(tn_ref_id)
                if type_names is None:
                    raise SerializationError("Invalid CLIXML TNRef RefId '%s'" % tn_ref_id)
                obj.type_names = list(type_names)

            elif tag == "ToString":
                obj.to_string = deserialize_string(child.text)

            elif tag == "Props":
                for prop in child:
                    obj.adapted[_read_name(prop)] = t.cast(ClixmlValue, self._read(prop))

            elif tag == "MS":
                obj.extended.update(self._read_member_set(child).members)

            else:
                # Anything else is the base value, like PowerShell a later one
                # replaces an earlier one.
                obj.base = t.cast("ClixmlPrimitive | ClixmlObject | ClixmlList | ClixmlDict | None", self._read(child))

        return obj

    def _read_dict(self, element: ET.Element) -> ClixmlDict:
        dct = ClixmlDict()
        for entry in element:
            key: ClixmlValue = None
            value: ClixmlValue = None
            for entry_value in entry:
                name = entry_value.attrib.get("N")
                if name == "Key":
                    key = t.cast(ClixmlValue, self._read(entry_value))
                elif name == "Value":
                    value = t.cast(ClixmlValue, self._read(entry_value))
            dct.entries.append((key, value))

        return dct

    def _read_member_set(self, element: ET.Element) -> ClixmlMemberSet:
        member_set = ClixmlMemberSet(_source=element)
        for member in element:
            if _local_name(member.tag) == "MS":
                member_set.members[_read_name(member)] = self._read_member_set(member)
            else:
                member_set.members[_read_name(member)] = t.cast(ClixmlValue, self._read(member))

        return member_set

    def _read_primitive_value(self, tag: str, element: ET.Element) -> t.Any:
        text = element.text or ""

        if tag in _STRING_TAGS:
            return deserialize_string(text)
        elif tag in _INTEGER_TAGS:
            return int(text)
        elif tag in _LEXICAL_TAGS:
            return text
        elif tag == "B":
            return text.lower() == "true"
        elif tag == "C":
            return chr(int(text))
        elif tag in ("Sg", "Db"):
            return float(text)
        elif tag == "D":
            return decimal.Decimal(text)
        elif tag == "BA":
            return base64.b64decode(text)
        elif tag == "G":
            return uuid.UUID(text)
        elif tag == "SS":
            return base64.b64decode(text)
        else:  # PR
            return self._read_progress_record(element)

    def _read_progress_record(self, element: ET.Element) -> ClixmlProgressRecord:
        fields: dict[str, t.Any] = {}
        for child in element:
            tag = _local_name(child.tag)
            if tag in ("S", "Nil"):
                fields["CO"] = deserialize_string(child.text) if tag == "S" else None
            else:
                fields[tag] = deserialize_string(child.text)

        return ClixmlProgressRecord(
            activity=fields.get("AV", ""),
            activity_id=int(fields.get("AI", "0")),
            current_operation=fields.get("CO"),
            parent_activity_id=int(fields.get("PI", "-1")),
            percent_complete=int(fields.get("PC", "-1")),
            record_type=fields.get("T", "Processing"),
            seconds_remaining=int(fields.get("SR", "-1")),
            status_description=fields.get("SD", ""),
        )


class _ClixmlWriter:
    def __init__(self) -> None:
        # The reference state of the document being written. The writer is
        # only used while the nodes are alive so their id() is stable.
        self._object_ids: dict[int, str] = {}
        self._type_name_ids: dict[tuple[str, ...], str] = {}

    def write(self, value: ClixmlNode, name: str | None = None) -> ET.Element:
        if value is None:
            element = ET.Element("Nil")

        elif isinstance(value, ClixmlObject):
            ref_id = self._object_ids.get(id(value))
            if ref_id is not None:
                element = ET.Element("Ref", RefId=ref_id)
            else:
                element = self._write_object(value)

        elif isinstance(value, ClixmlPrimitive):
            element = self._write_primitive(value)

        elif isinstance(value, ClixmlList):
            element = ET.Element(value.tag)
            for item in value.items:
                element.append(self.write(item))

        elif isinstance(value, ClixmlDict):
            element = self._write_dict(value)

        else:
            element = ET.Element("MS")
            self._write_members(element, value.members)

        # The name is set last, the legacy serializer always placed it after
        # the RefId.
        if name is not None:
            element.attrib["N"] = _serialize_name(name)

        return element

    def _write_object(self, value: ClixmlObject) -> ET.Element:
        # The RefId is allocated before the object's children so the ids are
        # in document order.
        ref_id = str(len(self._object_ids))
        self._object_ids[id(value)] = ref_id
        element = ET.Element("Obj", RefId=ref_id)

        if value.type_names:
            type_names = tuple(value.type_names)
            tn_ref_id = self._type_name_ids.get(type_names)
            if tn_ref_id is None:
                tn_ref_id = str(len(self._type_name_ids))
                self._type_name_ids[type_names] = tn_ref_id
                tn = ET.SubElement(element, "TN", RefId=tn_ref_id)
                for type_name in type_names:
                    ET.SubElement(tn, "T").text = _serialize_name(type_name)
            else:
                ET.SubElement(element, "TNRef", RefId=tn_ref_id)

        if value.to_string is not None:
            ET.SubElement(element, "ToString").text = serialize_string(value.to_string)

        if value.base is not None:
            element.append(self.write(value.base))

        # PowerShell writes Props before MS, either order is valid but the
        # legacy serializer order is kept.
        if value.extended:
            self._write_members(ET.SubElement(element, "MS"), value.extended)

        if value.adapted:
            props = ET.SubElement(element, "Props")
            for prop_name, prop_value in value.adapted.items():
                props.append(self.write(prop_value, prop_name))

        return element

    def _write_members(
        self,
        parent: ET.Element,
        members: dict[str, ClixmlValue | ClixmlMemberSet],
    ) -> None:
        for member_name, member_value in members.items():
            parent.append(self.write(member_value, member_name))

    def _write_dict(self, value: ClixmlDict) -> ET.Element:
        element = ET.Element("DCT")
        for key, entry_value in value.entries:
            entry = ET.SubElement(element, "En")
            entry.append(self.write(key, "Key"))
            entry.append(self.write(entry_value, "Value"))

        return element

    def _write_primitive(self, value: ClixmlPrimitive) -> ET.Element:
        tag = value.tag
        element = ET.Element(tag)
        if tag == "PR":
            self._write_progress_record(element, value.value)
        else:
            element.text = _format_primitive(tag, value.value)

        return element

    def _write_progress_record(self, element: ET.Element, record: ClixmlProgressRecord) -> None:
        ET.SubElement(element, "AV").text = serialize_string(record.activity)
        ET.SubElement(element, "AI").text = str(record.activity_id)
        if record.current_operation is None:
            ET.SubElement(element, "Nil")
        else:
            ET.SubElement(element, "S").text = serialize_string(record.current_operation)
        ET.SubElement(element, "PI").text = str(record.parent_activity_id)
        ET.SubElement(element, "PC").text = str(record.percent_complete)
        ET.SubElement(element, "T").text = serialize_string(record.record_type)
        ET.SubElement(element, "SR").text = str(record.seconds_remaining)
        ET.SubElement(element, "SD").text = serialize_string(record.status_description)


def _format_primitive(tag: str, value: t.Any) -> str:
    # The value is formatted leniently, a str is accepted for any tag and is
    # written as is like the legacy serializer always has.
    if tag in _STRING_TAGS:
        return t.cast(str, serialize_string(value))
    elif tag == "C":
        if not isinstance(value, str) or len(value) != 1 or ord(value) > 0xFFFF:
            raise SerializationError("A CLIXML char must be a single UTF-16 code unit, got %r" % (value,))
        return str(ord(value))
    elif tag == "B":
        return str(value).lower()
    elif tag == "DT":
        return serialize_datetime(value)
    elif tag in ("BA", "SS"):
        return base64.b64encode(value).decode()
    elif tag == "D" and isinstance(value, decimal.Decimal):
        # A Decimal str can use an exponent which xs:decimal does not allow.
        return format(value, "f")
    elif tag in ("Sg", "Db") and isinstance(value, float) and not math.isfinite(value):
        return "NaN" if math.isnan(value) else ("INF" if value > 0 else "-INF")
    else:
        return str(value)


def _local_name(tag: str) -> str:
    # Strips the XML namespace, PSRP does not use one but a CLIXML document
    # from PowerShell does.
    if tag.startswith("{"):
        return tag.rpartition("}")[2]
    return tag


def _read_name(element: ET.Element) -> str:
    return deserialize_string(element.attrib.get("N"))


def _decode_string_escape(match: re.Match[str]) -> str:
    return chr(int(match.group(1), 16))


def _encode_string_escape(match: re.Match[str]) -> str:
    hex_char = binascii.hexlify(match.group(0).encode("utf-16-be", errors="surrogatepass")).decode().upper()
    return "".join(["_x%s_" % hex_char[i : i + 4] for i in range(0, len(hex_char), 4)])


def serialize_string(value: str | None) -> str | None:
    """Encode a string value, escaping the chars XML cannot represent."""
    if value is None:
        return None

    # Escape a literal _x first so it is not read as an escape sequence.
    string_value = value
    if "_" in string_value:
        string_value = _STRING_SERIAL_ESCAPE_ESCAPE.sub("_x005F_\\1", string_value)

    # Printable ASCII strings cannot contain any of the control or surrogate
    # pair characters that need encoding, this is a lot faster than scanning
    # with the regex.
    if not (string_value.isascii() and string_value.isprintable()):
        string_value = _STRING_SERIAL_ESCAPE.sub(_encode_string_escape, string_value)

    return string_value


def deserialize_string(value: str | None) -> str:
    """Decode a string value, None is an empty string."""
    if value is None:
        return ""

    # Fast path, only strings containing an _xHHHH_ escape need decoding.
    if "_" not in value or ("_x" not in value and "_X" not in value):
        return value

    decoded = _STRING_DESERIAL_ESCAPE.sub(_decode_string_escape, value)

    # A char outside the BMP is escaped as its UTF-16 surrogate pair, e.g.
    # _xD834__xDD1E_, which decodes to 2 lone surrogates. Round tripping
    # through UTF-16 joins each pair into the char it represents, a lone
    # surrogate without its pair is kept as is.
    if not decoded.isascii() and _SURROGATE.search(decoded):
        decoded = decoded.encode("utf-16-be", errors="surrogatepass").decode("utf-16-be", errors="surrogatepass")

    return decoded


@functools.lru_cache(maxsize=1024)
def _serialize_name(value: str) -> str:
    # Property and type names come from a small set and are written for every
    # property, caching the escaped form is a lot faster.
    return t.cast(str, serialize_string(value))


def serialize_datetime(value: t.Any) -> str:
    """Encode a DateTime value, a non datetime value is used as is."""
    if not isinstance(value, datetime.datetime):
        return str(value)

    # Matches how PowerShell serializes the DateTime Kind. A naive datetime has
    # no offset and is Unspecified, UTC uses Z and is Utc, any other timezone
    # uses its offset and is converted to Local by the receiver.
    if value.tzname() == "UTC" and value.utcoffset() == datetime.timedelta(0):
        return value.replace(tzinfo=None).isoformat() + "Z"

    return value.isoformat()


def encrypt_secure_string(
    cipher: SessionCipher | None,
    value: str,
) -> bytes:
    """Encrypt a SecureString value with the session key."""
    if cipher is None:
        raise SerializationError("Cannot generate secure string as cipher is not initialised")

    # convert the string to a UTF-16 byte string as that is what is expected
    # in Windows.
    return cipher.encrypt(value.encode("utf-16-le"))


def decrypt_secure_string(
    cipher: SessionCipher,
    value: bytes,
) -> str:
    """Decrypt a SecureString value with the session key."""
    return cipher.decrypt(value).decode("utf-16-le")
