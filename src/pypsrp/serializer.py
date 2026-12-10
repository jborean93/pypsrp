# Copyright: (c) 2018, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

import base64
import binascii
import collections.abc as c
import datetime
import logging
import re
import typing as t
import uuid
import xml.etree.ElementTree as ET
from queue import Queue

from cryptography.hazmat.primitives.padding import PKCS7

from pypsrp.complex_objects import (
    ApartmentState,
    Color,
    CommandMetadataCount,
    CommandOrigin,
    ComplexObject,
    Coordinates,
    CultureInfo,
    DictionaryMeta,
    GenericComplexObject,
    HostMethodIdentifier,
    InformationalRecord,
    KeyInfoDotNet,
    ListMeta,
    ObjectMeta,
    ParameterMetadata,
    PipelineResultTypes,
    ProgressRecordType,
    PSCredential,
    PSThreadOptions,
    QueueMeta,
    RemoteStreamOptions,
    SessionStateEntryVisibility,
    Size,
    StackMeta,
)
from pypsrp.exceptions import SerializationError
from pypsrp.messages import (
    DebugRecord,
    ErrorRecordMessage,
    InformationRecord,
    VerboseRecord,
    WarningRecord,
)

log = logging.getLogger(__name__)

_PackFunction = t.Callable[["Serializer", ObjectMeta, t.Any], "ET.Element | str | None"]
_UnpackFunction = t.Callable[["Serializer", ET.Element], t.Any]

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

# The largest magnitude a System.Decimal can hold.
_DECIMAL_MAX = 2**96 - 1


def _decode_string_escape(match: re.Match[str]) -> str:
    return chr(int(match.group(1), 16))


def _serialize_datetime(value: t.Any) -> str:
    if not isinstance(value, datetime.datetime):
        return str(value)

    # Matches how PowerShell serializes the DateTime Kind. A naive datetime has
    # no offset and is Unspecified, UTC uses Z and is Utc, any other timezone
    # uses its offset and is converted to Local by the receiver.
    if value.tzname() == "UTC" and value.utcoffset() == datetime.timedelta(0):
        return value.replace(tzinfo=None).isoformat() + "Z"

    return value.isoformat()


def _encode_string_escape(match: re.Match[str]) -> str:
    hex_char = binascii.hexlify(match.group(0).encode("utf-16-be", errors="surrogatepass")).decode().upper()
    return "".join(["_x%s_" % hex_char[i : i + 4] for i in range(0, len(hex_char), 4)])


def _element_text(element: ET.Element) -> str:
    # Primitive elements always contain text. A missing value is passed
    # through as is so malformed data fails the same way it always has.
    return t.cast(str, element.text)


def _element_to_string(element: ET.Element, element_string: str | None) -> str:
    # Returns the original XML string if one was provided, otherwise
    # serializes the element.
    if element_string is not None:
        return element_string

    return ET.tostring(element, encoding="utf-8", method="xml").decode()


class Serializer:
    def __init__(self) -> None:
        self.obj_id = 0
        self.obj: dict[str, t.Any] = {}
        self.tn_id = 0
        # Maps both a TN RefId to the type names and a main type name to its RefId
        self.tn: dict[str, t.Any] = {}

        self.cipher: t.Any = None

    def serialize(
        self,
        value: t.Any,
        metadata: ObjectMeta | None = None,
        parent: ET.Element | None = None,
        clear: bool = True,
    ) -> ET.Element | None:
        """
        Serializes a raw value or class into an XML Element that can be sent
        over to the remote host.

        :param value: The value to serialize
        :param metadata: Any extra metadata to control how to serialize the
            value, if None then the value will be inferred by the type
        :param parent: Whether to append the element onto a parent element
        :param clear: Whether to clear the Obj and TN reference map, this
            should only be True when initially calling serialize
        :return: The XML Element from the serializied value
        """
        if clear:
            self._clear()

        if isinstance(value, ET.Element):
            value_element = t.cast(ET.Element, value)
            if metadata is not None and metadata.name is not None:
                value_element.attrib["N"] = metadata.name

            if parent is not None:
                parent.append(value_element)

            return value_element

        # The metadata may be shared, so the resolved tag is kept locally rather
        # than being set on the metadata.
        metadata = metadata or ObjectMeta()
        tag = metadata.tag
        if tag == "*":
            if isinstance(value, TaggedValue):
                tag = value.tag
                value = value.value
            else:
                tag = self._get_tag_from_value(value)

        pack_function = _PACK_FUNCTIONS[tag]

        if value is None:
            if metadata.optional:
                return None
            element = ET.Element("Nil")
        else:
            element_value = pack_function(self, metadata, value)
            if isinstance(element_value, str):
                element = ET.Element(tag)
                element.text = element_value
            else:
                element = t.cast(ET.Element, element_value)

        if metadata.name is not None:
            element.attrib["N"] = metadata.name

        if parent is not None:
            parent.append(element)

        return element

    def deserialize(
        self,
        element: ET.Element | str,
        metadata: ObjectMeta | None = None,
        clear: bool = True,
    ) -> t.Any:
        if clear:
            self._clear()

        # The XML string is only needed for a few code paths. Producing it
        # with ET.tostring is expensive, so it is only done when required.
        element_string: str | None = None
        if isinstance(element, str):
            element_string = element
            try:
                element = ET.fromstring(element)
            except ET.ParseError as err:
                log.warning("Failed to parse data '%s' as XML, return raw xml: %s" % (element_string, str(err)))
                return element_string

        # Unlike serialize(), the resolved tag is set on the metadata. List
        # entries share the list's value metadata so an entry can affect how
        # later entries are deserialized. Host method call args rely on this,
        # e.g. the ProgressRecord in WriteProgress is returned as an XML string.
        metadata = metadata or ObjectMeta()
        if metadata.tag == "*":
            metadata.tag = element.tag

        # get the object types so we store the TN Ref ids for later use
        obj_types = self._get_types_from_obj(element)

        # check if it is a primitive object
        unpack_function = _UNPACK_FUNCTIONS.get(element.tag)
        if unpack_function is not None:
            return unpack_function(self, element)

        # Not a primitive object, so try and decode the complex object from its
        # types. A bare container element, like the <DCT> or <IE> in an <Obj>
        # of a type without metadata, has no types of its own so is decoded
        # based on its tag. Otherwise it would be returned as an XML string
        # and any objects inside it would not be registered for a later <Ref>.
        if type(metadata) is ObjectMeta and metadata.object is None and element.tag not in _CONTAINER_TAGS:
            structures = _TYPE_METADATA

            # fallback to GenericComplexObject if no types were defined
            if metadata.tag == "Obj" and len(obj_types) == 0:
                obj_types = ["System.Object"]

            metadata = None
            for obj_type in obj_types:
                if obj_type.startswith("Deserialized.System."):
                    obj_type = obj_type[13:]

                is_list = False
                if obj_type.endswith("[]"):
                    obj_type = obj_type[0:-2]
                    is_list = True
                elif obj_type.startswith("System.Collections.Generic.List`1[["):
                    list_info = obj_type[35:-1]
                    obj_type = list_info.split(",")[0]
                    is_list = True
                elif obj_type.startswith("System.Collections.ObjectModel.Collection`1[["):
                    list_info = obj_type[45:-1]
                    obj_type = list_info.split(",")[0]
                    is_list = True
                elif obj_type.startswith("System.Collections.ObjectModel.ReadOnlyCollection`1[["):
                    list_info = obj_type[53:-1]
                    obj_type = list_info.split(",")[0]
                    is_list = True
                elif obj_type.startswith("System.Collections.Generic.Dictionary`2[["):
                    dict_meta = obj_type[41:-2].split("],[")
                    key_type = structures.get(dict_meta[0].split(",")[0], ObjectMeta)()
                    value_type = structures.get(dict_meta[1].split(",")[0], ObjectMeta)()
                    metadata = DictionaryMeta(dict_key_meta=key_type, dict_value_meta=value_type)
                    break

                meta_factory = structures.get(obj_type)
                if meta_factory is not None:
                    metadata = meta_factory()
                    if is_list:
                        metadata = ListMeta(list_value_meta=metadata)
                    break

        # we were unable to find the complex object type so just return the
        # element
        obj: t.Any
        if metadata is None:
            obj = element_string = _element_to_string(element, element_string)
        elif metadata.tag == "Obj":
            obj = self._deserialize_obj(element, metadata)
        elif metadata.tag == "ObjDynamic":
            obj = self._deserialize_dynamic_obj(element, metadata)
        elif metadata.tag in ["LST", "IE"]:
            obj = self._deserialize_lst(element, metadata)
        elif metadata.tag == "QUE":
            obj = self._deserialize_que(element)
        elif metadata.tag == "STK":
            obj = self._deserialize_stk(element)
        elif metadata.tag == "DCT":
            obj = self._deserialize_dct(element)
        else:
            log.warning("Unknown metadata tag type '%s', failed to deserialize object", metadata.tag)
            obj = element_string = _element_to_string(element, element_string)

        if element.tag == "Obj":
            self.obj[element.attrib["RefId"]] = obj

        if isinstance(obj, ComplexObject):
            obj._xml = _element_to_string(element, element_string)

        return obj

    def _get_tag_from_value(
        self,
        value: t.Any,
    ) -> str:
        # Get's the XML tag based on the value type, this is a simple list
        # and explicit tagging is recommended.

        value_type = t.cast("type[t.Any]", type(value))
        if value_type is int:
            # The first type that fits, like PowerShell does for a literal.
            if -0x80000000 <= value <= 0x7FFFFFFF:
                return "I32"
            elif -0x8000000000000000 <= value <= 0x7FFFFFFFFFFFFFFF:
                return "I64"
            elif abs(value) <= _DECIMAL_MAX:
                return "D"
            else:
                return "Db"
        elif value_type is bool:
            return "B"
        elif value_type is float:
            return "Db"
        elif value_type is str:
            return "S"
        elif value_type is bytes:
            # This will only occur in Python 3 as a byte string in Python 2 is
            # a str. If users on that platform want a BA then they need to
            # explicitly set the metadata themselves
            return "BA"
        elif value_type is uuid.UUID:
            return "G"
        elif isinstance(value, datetime.datetime):
            return "DT"
        elif value_type is list:
            return "LST"
        elif value_type is dict:
            return "DCT"
        elif isinstance(value, Queue):
            return "QUE"
        elif isinstance(value, GenericComplexObject):
            return "ObjDynamic"
        elif isinstance(value, ComplexObject):
            return "Obj"
        else:
            # catch all, this probably isn't right but will not throw an
            # error
            return "S"

    def _serialize_obj(
        self,
        _metadata: ObjectMeta,
        value: t.Any,
    ) -> ET.Element:
        obj = ET.Element("Obj", RefId=self._get_obj_id())

        if len(value._types) > 0:
            self._create_tn(obj, value._types)

        to_string_value = value._to_string
        if to_string_value is not None:
            ET.SubElement(obj, "ToString").text = self._serialize_string(to_string_value)

        for attr, property_meta in value._property_sets:
            attr_value = getattr(value, attr)
            self._create_obj(obj, attr_value, meta=property_meta)

        def serialize_prop(parent: str, properties: tuple[tuple[str, ObjectMeta], ...]) -> None:
            if len(properties) == 0:
                return
            parent_et = ET.SubElement(obj, parent)
            for attr, property_meta in properties:
                attr_value = getattr(value, attr)
                self._create_obj(parent_et, attr_value, meta=property_meta)

        serialize_prop("MS", value._extended_properties)
        serialize_prop("Props", value._adapted_properties)

        return obj

    def _serialize_dynamic_obj(
        self,
        _metadata: ObjectMeta,
        value: t.Any,
    ) -> ET.Element:
        obj = ET.Element("Obj", RefId=self._get_obj_id())
        self.obj[obj.attrib["RefId"]] = value

        if len(value.types) > 0:
            self._create_tn(obj, value.types)

        if value.to_string is not None:
            ET.SubElement(obj, "ToString").text = self._serialize_string(value.to_string)

        for prop in value.property_sets:
            self._create_obj(obj, prop)

        def set_properties(element: str, prop_name: str) -> None:
            prop_keys = list(getattr(value, prop_name).keys())
            if len(prop_keys) == 0:
                return

            parent = ET.SubElement(obj, element)
            prop_keys.sort()
            for key in prop_keys:
                prop = getattr(value, prop_name)[key]
                self._create_obj(parent, prop, key=key)

        set_properties("MS", "extended_properties")
        set_properties("Props", "adapted_properties")

        return obj

    def _serialize_que(
        self,
        metadata: ObjectMeta,
        values: Queue[t.Any],
    ) -> ET.Element:
        obj = ET.Element("Obj", RefId=self._get_obj_id())
        if not isinstance(metadata, QueueMeta):
            metadata = QueueMeta(name=metadata.name, optional=metadata.optional)
        self._create_tn(obj, metadata.list_types)

        que = ET.SubElement(obj, "QUE")
        # Copy the entries rather than calling get() which empties the
        # caller's queue.
        with values.mutex:
            entries = list(values.queue)

        for value in entries:
            self.serialize(value, metadata.list_value_meta, parent=que, clear=False)

        return obj

    def _serialize_stk(
        self,
        metadata: ObjectMeta,
        values: list[t.Any],
    ) -> ET.Element:
        # The STK tag is only set by a StackMeta
        metadata = t.cast(StackMeta, metadata)
        obj = ET.Element("Obj", RefId=self._get_obj_id())
        self._create_tn(obj, metadata.list_types)

        stk = ET.SubElement(obj, "STK")
        # The last entry is the top of the stack and is serialized first.
        for value in reversed(values):
            self.serialize(value, metadata.list_value_meta, parent=stk, clear=False)

        return obj

    def _serialize_ie(
        self,
        metadata: ObjectMeta,
        values: c.Iterable[t.Any],
    ) -> ET.Element:
        return self._serialize_lst(metadata, values, tag="IE")

    def _serialize_lst(
        self,
        metadata: ObjectMeta,
        values: c.Iterable[t.Any],
        tag: str = "LST",
    ) -> ET.Element:
        obj = ET.Element("Obj", RefId=self._get_obj_id())
        if not isinstance(metadata, ListMeta):
            metadata = ListMeta(name=metadata.name, optional=metadata.optional)
        self._create_tn(obj, metadata.list_types)

        lst = ET.SubElement(obj, tag)
        for value in iter(values):
            self.serialize(value, metadata.list_value_meta, parent=lst, clear=False)

        return obj

    def _serialize_dct(
        self,
        metadata: ObjectMeta,
        values: dict[t.Any, t.Any] | tuple[tuple[t.Any, t.Any], ...],
    ) -> ET.Element:
        obj = ET.Element("Obj", RefId=self._get_obj_id())
        if not isinstance(metadata, DictionaryMeta):
            metadata = DictionaryMeta(name=metadata.name, optional=metadata.optional)
        self._create_tn(obj, metadata.dict_types)

        dct = ET.SubElement(obj, "DCT")

        # allow dicts to be defined as a tuple so that the order is kept
        iterator: c.Iterable[tuple[t.Any, t.Any]]
        if isinstance(values, tuple):
            iterator = values
        else:
            iterator = values.items()

        for key, value in iterator:
            en = ET.SubElement(dct, "En")
            self.serialize(key, metadata.dict_key_meta, parent=en, clear=False)
            self.serialize(value, metadata.dict_value_meta, parent=en, clear=False)

        return obj

    def _serialize_string(
        self,
        value: str | None,
    ) -> str | None:
        if value is None:
            return None

        # Escape a literal _x first so it is not read as an escape sequence.
        string_value = value
        if "_" in string_value:
            string_value = _STRING_SERIAL_ESCAPE_ESCAPE.sub("_x005F_\\1", string_value)

        # Printable ASCII strings cannot contain any of the control or
        # surrogate pair characters that need encoding, this is a lot faster
        # than scanning with the regex.
        if not (string_value.isascii() and string_value.isprintable()):
            string_value = _STRING_SERIAL_ESCAPE.sub(_encode_string_escape, string_value)

        return string_value

    def _serialize_secure_string(
        self,
        value: str,
    ) -> str:
        if self.cipher is None:
            raise SerializationError("Cannot generate secure string as cipher is not initialised")

        # convert the string to a UTF-16 byte string as that is what is
        # expected in Windows.
        string_bytes = value.encode("utf-16-le")

        padder = PKCS7(self.cipher.algorithm.block_size).padder()
        padded_data = padder.update(string_bytes) + padder.finalize()

        encryptor = self.cipher.encryptor()
        ss_value = encryptor.update(padded_data) + encryptor.finalize()
        ss_string = base64.b64encode(ss_value).decode()

        return ss_string

    def _deserialize_obj(
        self,
        element: ET.Element,
        metadata: ObjectMeta,
    ) -> t.Any:
        obj = metadata.object()
        self.obj[element.attrib["RefId"]] = obj

        to_string_value = element.find("ToString")
        if to_string_value is not None:
            obj._to_string = self._deserialize_string(to_string_value.text)

        def deserialize_property(prop_tag: str, properties: tuple[tuple[str, ObjectMeta], ...]) -> None:
            for attr, property_meta in properties:
                property_name = "Unknown"
                property_filter = ""
                if property_meta.name is not None:
                    property_name = property_meta.name
                    property_filter = "[@N='%s']" % property_meta.name

                tags = [property_meta.tag]
                # The below tags are actually seen as Obj in the parent element
                if property_meta.tag in ["DCT", "LST", "IE", "QUE", "STK", "ObjDynamic"]:
                    tags = ["Obj", "Ref"]

                val = None
                for tag in tags:
                    val = element.find("%s%s%s" % (prop_tag, tag, property_filter))
                    if val is not None:
                        break

                if val is None and not property_meta.optional:
                    val = element.find("%sNil%s" % (prop_tag, property_filter))
                    if val is None:
                        obj_name = str(obj) if obj._to_string is not None else "Unknown"
                        err_msg = "Mandatory return value for '%s' was not found on object %s" % (
                            property_name,
                            obj_name,
                        )
                        raise SerializationError(err_msg)
                    val = None
                elif val is not None:
                    val = self.deserialize(val, property_meta, clear=False)

                setattr(obj, attr, val)

        deserialize_property("", obj._property_sets)
        deserialize_property("Props/", obj._adapted_properties)
        deserialize_property("MS/", obj._extended_properties)

        return obj

    def _deserialize_dynamic_obj(
        self,
        element: ET.Element,
        metadata: ObjectMeta,
    ) -> t.Any:
        obj = metadata.object()
        self.obj[element.attrib["RefId"]] = obj

        for obj_property in element:
            if obj_property.tag == "TN":
                for obj_type in obj_property:
                    obj.types.append(obj_type.text)
                self.tn[obj_property.attrib["RefId"]] = obj.types
            elif obj_property.tag == "TNRef":
                obj.types = self.tn[obj_property.attrib["RefId"]]
            elif obj_property.tag == "Props":
                for adapted_property in obj_property:
                    key = adapted_property.attrib["N"]
                    value = self.deserialize(adapted_property, clear=False)
                    obj.adapted_properties[key] = value
            elif obj_property.tag == "MS":
                for extended_property in obj_property:
                    key = extended_property.attrib["N"]
                    value = self.deserialize(extended_property, clear=False)
                    obj.extended_properties[key] = value
            elif obj_property.tag == "ToString":
                value = self.deserialize(obj_property, clear=False)
                obj.to_string = value
            else:
                value = self.deserialize(obj_property, clear=False)
                obj.property_sets.append(value)

        return obj

    def _deserialize_lst(
        self,
        element: ET.Element,
        metadata: ObjectMeta | None = None,
    ) -> list[t.Any]:
        value_meta = getattr(metadata, "list_value_meta", None)

        # A bare <IE> element is the list itself, any other element, like the
        # <Obj> wrapper of a typed list, contains the list as a child.
        list_type = element.tag if element.tag in ["LST", "IE"] else "LST"
        list_value = list(self._deserialize_list_values(element, list_type, value_meta=value_meta))

        return list_value

    def _deserialize_que(
        self,
        element: ET.Element,
    ) -> Queue[t.Any]:
        queue: Queue[t.Any] = Queue()

        for entry in self._deserialize_list_values(element, "QUE"):
            queue.put(entry)

        return queue

    def _deserialize_stk(
        self,
        element: ET.Element,
    ) -> list[t.Any]:
        # no native Stack object in Python so just use a list
        stack = list(self._deserialize_list_values(element, "STK"))

        return stack

    def _deserialize_list_values(
        self,
        element: ET.Element,
        list_type: str,
        value_meta: ObjectMeta | None = None,
    ) -> c.Iterator[t.Any]:
        # A list is either the element itself, like a bare <IE>/<LST> that
        # was not wrapped in an <Obj>, or a child of the same name. An <Obj>
        # wrapped list can also use the <IE> form, e.g. a System.Object[] is
        # serialized as <Obj><IE>...</IE></Obj>.
        entries: ET.Element | None
        if element.tag == list_type:
            entries = element
        else:
            entries = element.find(list_type)
            if entries is None:
                entries = element.find("IE")
        if entries is None:
            return

        for entry in entries:
            entry_value = self.deserialize(entry, metadata=value_meta, clear=False)
            yield entry_value

    def _deserialize_dct(
        self,
        element: ET.Element,
    ) -> dict[t.Any, t.Any]:
        dictionary: dict[t.Any, t.Any] = {}
        # The entries are either in the element itself, for a bare <DCT>, or
        # in the <DCT> child of an <Obj>.
        entries = element.findall("En" if element.tag == "DCT" else "DCT/En")
        for entry in entries:
            key = entry.find("*[@N='Key']")
            value = entry.find("*[@N='Value']")

            key = self.deserialize(key if key is not None else "", clear=False)
            value = self.deserialize(value if value is not None else "", clear=False)
            dictionary[key] = value

        return dictionary

    def _deserialize_string(
        self,
        value: str | None,
    ) -> str:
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

    def _deserialize_secure_string(self, value: ET.Element) -> ET.Element | str:
        if self.cipher is None:
            # cipher is not set up so we can't decrypt the string, just return
            # the raw element
            return value

        ss_string = base64.b64decode(value.text or "")
        decryptor = self.cipher.decryptor()
        decrypted_bytes = decryptor.update(ss_string) + decryptor.finalize()

        unpadder = PKCS7(self.cipher.algorithm.block_size).unpadder()
        unpadded_bytes = unpadder.update(decrypted_bytes) + unpadder.finalize()
        decrypted_string = unpadded_bytes.decode("utf-16-le")

        return decrypted_string

    def _clear(self) -> None:
        self.obj_id = 0
        self.obj = {}
        self.tn = {}
        self.tn_id = 0

    def _get_obj_id(self) -> str:
        ref_id = str(self.obj_id)
        self.obj_id += 1
        return ref_id

    def _get_types_from_obj(
        self,
        element: ET.Element,
    ) -> list[str]:
        obj_types = [e.text or "" for e in element.findall("TN/T")]

        tn = element.find("TN")
        if tn is not None and len(obj_types) > 0:
            ref_id = tn.attrib["RefId"]
            self.tn[ref_id] = obj_types

        tn_ref = element.find("TNRef")
        if tn_ref is not None:
            ref_id = tn_ref.attrib["RefId"]
            obj_types = self.tn[ref_id]

        return obj_types

    def _create_tn(
        self,
        parent: ET.Element,
        types: list[str],
    ) -> None:
        main_type = types[0]
        ref_id = self.tn.get(main_type, None)
        if ref_id is None:
            ref_id = self.tn_id
            self.tn_id += 1
            self.tn[main_type] = ref_id

            tn = ET.SubElement(parent, "TN", RefId=str(ref_id))
            for type_name in types:
                ET.SubElement(tn, "T").text = type_name
        else:
            ET.SubElement(parent, "TNRef", RefId=str(ref_id))

    def _create_obj(
        self,
        parent: ET.Element,
        obj: t.Any,
        key: str | None = None,
        meta: ObjectMeta | None = None,
    ) -> None:
        if isinstance(obj, ComplexObject):
            for ref, value in self.obj.items():
                if value == obj:
                    sub_element = ET.SubElement(parent, "Ref", RefId=ref)
                    if key is not None:
                        sub_element.attrib["N"] = key
                    return

        if meta is None:
            meta = ObjectMeta(name=key)
        self.serialize(obj, metadata=meta, parent=parent, clear=False)


class TaggedValue:
    def __init__(
        self,
        tag: str,
        value: t.Any,
    ) -> None:
        self.tag = tag
        self.value = value


# Lookup tables used by Serializer, built once at import. deserialize() can
# set the tag on the metadata it is given, so _TYPE_METADATA holds factories
# that create new metadata for each lookup rather than shared instances.
_CONTAINER_TAGS = frozenset(("LST", "IE", "QUE", "STK", "DCT"))

_PACK_FUNCTIONS: dict[str, _PackFunction] = {
    # primitive types
    "S": lambda s, m, d: s._serialize_string(d),
    "ToString": lambda s, m, d: s._serialize_string(d),
    "C": lambda s, m, d: str(ord(d)),
    "B": lambda s, m, d: str(d).lower(),
    "DT": lambda s, m, d: _serialize_datetime(d),
    "TS": lambda s, m, d: str(d),
    "By": lambda s, m, d: str(d),
    "SB": lambda s, m, d: str(d),
    "U16": lambda s, m, d: str(d),
    "I16": lambda s, m, d: str(d),
    "U32": lambda s, m, d: str(d),
    "I32": lambda s, m, d: str(d),
    "U64": lambda s, m, d: str(d),
    "I64": lambda s, m, d: str(d),
    "Sg": lambda s, m, d: str(d),
    "Db": lambda s, m, d: str(d),
    "D": lambda s, m, d: str(d),
    "BA": lambda s, m, d: base64.b64encode(d).decode(),
    "G": lambda s, m, d: str(d),
    "URI": lambda s, m, d: s._serialize_string(d),
    "Version": lambda s, m, d: str(d),
    "XD": lambda s, m, d: s._serialize_string(d),
    "SBK": lambda s, m, d: s._serialize_string(d),
    "SS": lambda s, m, d: s._serialize_secure_string(d),
    "Obj": Serializer._serialize_obj,
    "ObjDynamic": Serializer._serialize_dynamic_obj,
    "LST": Serializer._serialize_lst,
    "IE": Serializer._serialize_ie,
    "QUE": Serializer._serialize_que,
    "STK": Serializer._serialize_stk,
    "DCT": Serializer._serialize_dct,
}

_UNPACK_FUNCTIONS: dict[str, _UnpackFunction] = {
    # Primitive types
    "S": lambda s, d: s._deserialize_string(d.text),
    "ToString": lambda s, d: s._deserialize_string(d.text),
    "C": lambda s, d: chr(int(_element_text(d))),
    "B": lambda s, d: _element_text(d).lower() == "true",
    "DT": lambda s, d: d.text,
    "TS": lambda s, d: d.text,
    "By": lambda s, d: int(_element_text(d)),
    "SB": lambda s, d: int(_element_text(d)),
    "U16": lambda s, d: int(_element_text(d)),
    "I16": lambda s, d: int(_element_text(d)),
    "U32": lambda s, d: int(_element_text(d)),
    "I32": lambda s, d: int(_element_text(d)),
    "U64": lambda s, d: int(_element_text(d)),
    "I64": lambda s, d: int(_element_text(d)),
    "Sg": lambda s, d: float(_element_text(d)),
    "Db": lambda s, d: float(_element_text(d)),
    "D": lambda s, d: d.text,  # TODO: deserialize this
    "BA": lambda s, d: base64.b64decode(_element_text(d)),
    "G": lambda s, d: uuid.UUID(_element_text(d)),
    "URI": lambda s, d: s._deserialize_string(d.text),
    "Nil": lambda s, d: None,
    "Version": lambda s, d: d.text,
    "XD": lambda s, d: s._deserialize_string(d.text),
    "SBK": lambda s, d: s._deserialize_string(d.text),
    "SS": lambda s, d: s._deserialize_secure_string(d),
    # references an object already deserialized
    "Ref": lambda s, d: s.obj[d.attrib["RefId"]],
}

_TYPE_METADATA: dict[str, t.Callable[[], ObjectMeta]] = {
    "Selected.Microsoft.PowerShell.Commands.GenericMeasureInfo": lambda: ObjectMeta("Obj", object=CommandMetadataCount),
    "System.Array": ListMeta,
    "System.Collections.ArrayList": ListMeta,
    "System.Collections.Hashtable": DictionaryMeta,
    "System.Collections.Generic.List": ListMeta,
    "System.Collections.Queue": QueueMeta,
    "System.Collections.Stack": StackMeta,
    "System.ConsoleColor": lambda: ObjectMeta("Obj", object=Color),
    "System.Management.Automation.CommandOrigin": lambda: ObjectMeta("Obj", object=CommandOrigin),
    "System.Management.Automation.DebugRecord": lambda: ObjectMeta("Obj", object=DebugRecord),
    "System.Management.Automation.ErrorRecord": lambda: ObjectMeta("Obj", object=ErrorRecordMessage),
    "System.Management.Automation.Host.Coordinates": lambda: ObjectMeta("Obj", object=Coordinates),
    "System.Management.Automation.Host.KeyInfo": lambda: ObjectMeta("Obj", object=KeyInfoDotNet),
    "System.Management.Automation.Host.Size": lambda: ObjectMeta("Obj", object=Size),
    "System.Management.Automation.InformationalRecord": lambda: ObjectMeta("Obj", object=InformationalRecord),
    "System.Management.Automation.InformationRecord": lambda: ObjectMeta("Obj", object=InformationRecord),
    "System.Management.Automation.ParameterMetadata": lambda: ObjectMeta("Obj", object=ParameterMetadata),
    "System.Management.Automation.ProgressRecordType": lambda: ObjectMeta("Obj", object=ProgressRecordType),
    "System.Management.Automation.PSBoundParametersDictionary": DictionaryMeta,
    "System.Management.Automation.PSCredential": lambda: ObjectMeta("Obj", object=PSCredential),
    "System.Management.Automation.PSObject": lambda: ObjectMeta("ObjDynamic", object=GenericComplexObject),
    "System.Management.Automation.PSPrimitiveDictionary": DictionaryMeta,
    "System.Management.Automation.PSTypeName": lambda: ObjectMeta("S"),
    "System.Management.Automation.Remoting.RemoteHostMethodId": lambda: ObjectMeta("Obj", object=HostMethodIdentifier),
    "System.Management.Automation.Runspaces.ApartmentState": lambda: ObjectMeta("Obj", object=ApartmentState),
    "System.Management.Automation.Runspaces.PipelineResultTypes": lambda: ObjectMeta("Obj", object=PipelineResultTypes),
    "System.Management.Automation.Runspaces.PSThreadOptions": lambda: ObjectMeta("Obj", object=PSThreadOptions),
    "System.Management.Automation.Runspaces.RemoteStreamOptions": lambda: ObjectMeta("Obj", object=RemoteStreamOptions),
    "System.Management.Automation.SessionStateEntryVisibility": lambda: ObjectMeta(
        "Obj", object=SessionStateEntryVisibility
    ),
    "System.Management.Automation.VerboseRecord": lambda: ObjectMeta("Obj", object=VerboseRecord),
    "System.Management.Automation.WarningRecord": lambda: ObjectMeta("Obj", object=WarningRecord),
    "System.Globalization.CultureInfo": lambda: ObjectMeta("Obj", object=CultureInfo),
    # Fallback to the GenericComplexObject
    "System.Object": lambda: ObjectMeta("ObjDynamic", object=GenericComplexObject),
    # Primitive types
    "System.String": lambda: ObjectMeta("S"),
    "System.Char": lambda: ObjectMeta("C"),
    "System.Boolean": lambda: ObjectMeta("B"),
    "System.DateTime": lambda: ObjectMeta("DT"),
    # None: lambda: ObjectMeta("TS"), # duration timespan
    "System.Byte": lambda: ObjectMeta("By"),
    "System.SByte": lambda: ObjectMeta("SB"),
    "System.UInt16": lambda: ObjectMeta("U16"),
    "System.Int16": lambda: ObjectMeta("I16"),
    "System.UInt32": lambda: ObjectMeta("U32"),
    "System.Int32": lambda: ObjectMeta("I32"),
    "System.UInt64": lambda: ObjectMeta("U64"),
    "System.Int64": lambda: ObjectMeta("I64"),
    "System.Single": lambda: ObjectMeta("Sg"),
    "System.Double": lambda: ObjectMeta("Db"),
    "System.Decimal": lambda: ObjectMeta("D"),
    # None: lambda: ObjectMeta("BA"), # Byte array base64 encoded
    "System.Guid": lambda: ObjectMeta("G"),
    "System.Uri": lambda: ObjectMeta("URI"),
    "System.Version": lambda: ObjectMeta("Version"),
    "System.Xml.XmlDocument": lambda: ObjectMeta("XD"),
    "System.Management.Automation.ScriptBlock": lambda: ObjectMeta("SBK"),
    "System.Security.SecureString": lambda: ObjectMeta("SS"),
}
