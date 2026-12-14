# Copyright: (c) 2018, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

from __future__ import annotations

import collections.abc as c
import datetime
import logging
import typing as t
import uuid
import warnings
import xml.etree.ElementTree as ET
from queue import Queue

from pypsrp._clixml import (
    ClixmlDict,
    ClixmlList,
    ClixmlMemberSet,
    ClixmlNode,
    ClixmlObject,
    ClixmlPrimitive,
    ClixmlValue,
    SessionCipher,
    _ClixmlReader,
    decrypt_secure_string,
    encrypt_secure_string,
    write_clixml_element,
)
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
    ValueMeta,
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

# The largest magnitude a System.Decimal can hold.
_DECIMAL_MAX = 2**96 - 1


class _Omitted:
    """An optional property with no value, it is left out of the object."""


_OMITTED = _Omitted()


class ValueEncoder(t.Protocol):
    """Converts the caller facing values of one message to CLIXML nodes.

    A new encoder is created for each message so it can keep state for the
    message, like returning the same ClixmlObject for a value it has already
    encoded so it is written as a ``<Ref>``.
    """

    def to_clixml(
        self,
        value: t.Any,
        slot: ValueMeta,
    ) -> ClixmlValue:
        """Convert a value to a CLIXML node.

        :param value: The value to convert, never None as the serializer
            handles a None value
        :param slot: The ValueMeta of the property holding the value
        :return: The CLIXML node of the value
        """
        ...


class ValueDecoder(t.Protocol):
    """Converts the CLIXML nodes of one message to caller facing values.

    A new decoder is created for each message. A ``<Ref>`` in the message is
    read as the same ClixmlObject instance as the object it refers to, the
    decoder can use the node identity to return the same value for both.
    """

    def from_clixml(
        self,
        node: ClixmlValue,
        slot: ValueMeta,
    ) -> t.Any:
        """Convert a CLIXML node to a value.

        :param node: The CLIXML node of the value
        :param slot: The ValueMeta of the property holding the value
        :return: The value
        """
        ...


class ValueCodec(t.Protocol):
    """Serializes the caller facing values embedded in a PSRP message.

    The Serializer owns the fixed structure of each PSRP message. Wherever a
    message holds a value that comes from or goes to the caller, marked by a
    ValueMeta, it calls the codec instead. That is the pipeline input and
    output, the stream records, command parameters, host call arguments and
    results and the other values listed on the message classes.

    The codec works with the CLIXML nodes of a value, the encoding of the
    document like the RefIds and string escaping is done by the serializer.
    """

    def new_encoder(
        self,
        cipher: SessionCipher | None,
    ) -> ValueEncoder:
        """Create the encoder for the values in a message being serialized.

        :param cipher: The session key cipher for SecureStrings, None if the
            key exchange has not happened
        """
        ...

    def new_decoder(
        self,
        cipher: SessionCipher | None,
    ) -> ValueDecoder:
        """Create the decoder for the values in a message being deserialized.

        :param cipher: The session key cipher for SecureStrings, None if the
            key exchange has not happened
        """
        ...


class Serializer:
    def __init__(
        self,
        value_codec: ValueCodec | None = None,
    ) -> None:
        """
        Serializes PSRP messages to and from CLIXML.

        The values in a message that come from or go to the caller, marked by
        ValueMeta, are handed to the value codec. Everything else is the
        protocol structure of the message.

        :param value_codec: The codec for the caller facing values, defaults
            to the LegacyValueCodec for this serializer.
        """
        # The session key cipher used for SecureStrings.
        self.cipher: SessionCipher | None = None
        self.value_codec: ValueCodec = value_codec if value_codec is not None else LegacyValueCodec(self)

    def serialize(
        self,
        value: t.Any,
        metadata: ObjectMeta | None = None,
    ) -> ET.Element | None:
        """
        Serializes a raw value or class into an XML Element that can be sent
        over to the remote host.

        :param value: The value to serialize
        :param metadata: Any extra metadata to control how to serialize the
            value, if None then the value will be inferred by the type
        :return: The XML Element from the serializied value, None if the value
            is None and the metadata is optional
        """
        node = _LegacyEncoder(self, self.cipher).encode(value, metadata)
        if isinstance(node, _Omitted):
            return None

        return write_clixml_element(node, metadata.name if metadata is not None else None)

    def deserialize(
        self,
        element: ET.Element | str,
        metadata: ObjectMeta | None = None,
    ) -> t.Any:
        """
        Deserializes a CLIXML value.

        :param element: The XML element or string of the value
        :param metadata: Any extra metadata to control how to deserialize the
            value, if None then the type is inferred from the XML
        :return: The deserialized value
        """
        try:
            node = _ClixmlReader().read_node(element)
        except ET.ParseError as err:
            log.warning("Failed to parse data '%s' as XML, return raw xml: %s" % (element, str(err)))
            return element

        return _LegacyDecoder(self, self.cipher).decode(node, metadata)

    def serialize_value(
        self,
        value: t.Any,
        legacy_meta: ObjectMeta | None = None,
    ) -> ET.Element | None:
        """
        Serializes a caller facing value with the value codec as a message of
        its own, like pipeline input.

        :param value: The value to serialize
        :param legacy_meta: How the LegacyValueCodec serializes the value
        :return: The XML element of the value
        """
        return self.serialize(value, ValueMeta(legacy_meta=legacy_meta))

    def deserialize_value(
        self,
        data: str,
        legacy_meta: ObjectMeta | None = None,
    ) -> t.Any:
        """
        Deserializes a message that is a caller facing value as a whole, like
        pipeline output, with the value codec.

        :param data: The XML string of the message
        :param legacy_meta: How the LegacyValueCodec deserializes the value
        :return: The deserialized value
        """
        return self.deserialize(data, ValueMeta(legacy_meta=legacy_meta))


class LegacyValueCodec:
    def __init__(
        self,
        serializer: Serializer,
    ) -> None:
        """
        The value codec for the original pypsrp object model. A value is
        serialized based on its Python type or ComplexObject definition and
        deserialized to the matching ComplexObject or a GenericComplexObject.

        The protocol messages are built from the same object model, a
        serializer using this codec handles the values with the same encoder
        and decoder as the message around them.

        :param serializer: The serializer the codec belongs to
        """
        self._serializer = serializer

    def new_encoder(
        self,
        cipher: SessionCipher | None,
    ) -> ValueEncoder:
        return _LegacyEncoder(self._serializer, cipher)

    def new_decoder(
        self,
        cipher: SessionCipher | None,
    ) -> ValueDecoder:
        return _LegacyDecoder(self._serializer, cipher)


class _LegacyEncoder:
    def __init__(
        self,
        serializer: Serializer,
        cipher: SessionCipher | None,
    ) -> None:
        # Converts the ComplexObject based messages and values of one message
        # to CLIXML nodes.
        self._serializer = serializer
        self._cipher = cipher
        self._value_encoder: ValueEncoder | None = None

        # The node of each GenericComplexObject that was encoded. A later
        # property with the same object is written as a <Ref>, like the
        # serializer always has, any other value is written again.
        self._dynamic_objects: dict[int, ClixmlObject] = {}

    def to_clixml(
        self,
        value: t.Any,
        slot: ValueMeta,
    ) -> ClixmlValue:
        # The ValueEncoder implementation for the LegacyValueCodec.
        return t.cast(ClixmlValue, self.encode(value, slot.legacy_meta))

    def encode(
        self,
        value: t.Any,
        metadata: ObjectMeta | None,
    ) -> ClixmlValue | _Omitted:
        if isinstance(metadata, ValueMeta):
            if value is None:
                return _OMITTED if metadata.optional else None

            return self._get_value_encoder().to_clixml(value, metadata)

        if isinstance(value, ET.Element):
            # A value serialized by the caller, i.e. RunspacePool.serialize().
            # It is read so it can be written as part of this message with
            # RefIds that do not conflict.
            return t.cast(ClixmlValue, _ClixmlReader().read_node(value))

        metadata = metadata or ObjectMeta()
        tag = metadata.tag
        if tag == "*":
            if isinstance(value, TaggedValue):
                tag = value.tag
                value = value.value
            else:
                tag = _get_tag_from_value(value)

        pack_function = _PACK_FUNCTIONS[tag]

        if value is None:
            return _OMITTED if metadata.optional else None

        return pack_function(self, metadata, value)

    def _get_value_encoder(self) -> ValueEncoder:
        if isinstance(self._serializer.value_codec, LegacyValueCodec):
            return self

        if self._value_encoder is None:
            self._value_encoder = self._serializer.value_codec.new_encoder(self._cipher)
        return self._value_encoder

    def _encode_property(
        self,
        value: t.Any,
        metadata: ObjectMeta,
    ) -> ClixmlValue | _Omitted:
        if isinstance(value, GenericComplexObject):
            existing = self._dynamic_objects.get(id(value))
            if existing is not None:
                return existing

        return self.encode(value, metadata)

    def _encode_primitive(
        self,
        tag: str,
        value: t.Any,
    ) -> ClixmlPrimitive:
        return ClixmlPrimitive(tag, value)

    def _encode_secure_string(
        self,
        value: str,
    ) -> ClixmlPrimitive:
        return ClixmlPrimitive("SS", encrypt_secure_string(self._cipher, value))

    def _encode_obj(
        self,
        _metadata: ObjectMeta,
        value: ComplexObject,
    ) -> ClixmlObject:
        node = ClixmlObject(type_names=list(value._types), to_string=value._to_string)

        for attr, property_meta in value._property_sets:
            base = self._encode_property(getattr(value, attr), property_meta)
            if not isinstance(base, _Omitted):
                node.base = base

        for properties, members in [
            (value._extended_properties, node.extended),
            (value._adapted_properties, node.adapted),
        ]:
            for attr, property_meta in properties:
                if property_meta.name is None:
                    raise SerializationError(
                        "Cannot serialize property '%s' of %s without a name" % (attr, type(value).__name__)
                    )

                prop_value = self._encode_property(getattr(value, attr), property_meta)
                if not isinstance(prop_value, _Omitted):
                    members[property_meta.name] = prop_value

        return node

    def _encode_dynamic_obj(
        self,
        _metadata: ObjectMeta,
        value: GenericComplexObject,
    ) -> ClixmlObject:
        node = ClixmlObject(type_names=list(value.types), to_string=value.to_string)
        self._dynamic_objects.setdefault(id(value), node)

        if len(value.property_sets) > 1:
            raise SerializationError(
                "A GenericComplexObject can only have 1 property_sets entry, PowerShell only reads one base value"
            )

        for prop in value.property_sets:
            node.base = t.cast("ClixmlPrimitive | ClixmlObject | None", self._encode_property(prop, ObjectMeta()))

        for properties, members in [
            (value.extended_properties, node.extended),
            (value.adapted_properties, node.adapted),
        ]:
            for key in sorted(properties.keys()):
                members[key] = t.cast(ClixmlValue, self._encode_property(properties[key], ObjectMeta(name=key)))

        return node

    def _encode_list(
        self,
        metadata: ObjectMeta,
        values: c.Iterable[t.Any],
        tag: str = "LST",
        meta_type: type[ListMeta] = ListMeta,
    ) -> ClixmlObject:
        if not isinstance(metadata, meta_type):
            metadata = meta_type(name=metadata.name, optional=metadata.optional)
        list_meta = metadata

        items: list[ClixmlValue] = []
        for value in values:
            item = self.encode(value, list_meta.list_value_meta)
            if not isinstance(item, _Omitted):
                items.append(item)

        return ClixmlObject(type_names=list(list_meta.list_types), base=ClixmlList(tag, items))

    def _encode_que(
        self,
        metadata: ObjectMeta,
        values: Queue[t.Any],
    ) -> ClixmlObject:
        # Copy the entries rather than calling get() which empties the
        # caller's queue.
        with values.mutex:
            entries = list(values.queue)

        return self._encode_list(metadata, entries, tag="QUE", meta_type=QueueMeta)

    def _encode_stk(
        self,
        metadata: ObjectMeta,
        values: list[t.Any],
    ) -> ClixmlObject:
        # The STK tag is only set by a StackMeta. The last entry is the top of
        # the stack and is serialized first.
        return self._encode_list(metadata, list(reversed(values)), tag="STK", meta_type=StackMeta)

    def _encode_dct(
        self,
        metadata: ObjectMeta,
        values: dict[t.Any, t.Any] | tuple[tuple[t.Any, t.Any], ...],
    ) -> ClixmlObject:
        if not isinstance(metadata, DictionaryMeta):
            metadata = DictionaryMeta(name=metadata.name, optional=metadata.optional)

        # allow dicts to be defined as a tuple so that the order is kept
        iterator: c.Iterable[tuple[t.Any, t.Any]]
        if isinstance(values, tuple):
            iterator = values
        else:
            iterator = values.items()

        dct = ClixmlDict()
        for key, value in iterator:
            key_node = self.encode(key, metadata.dict_key_meta)
            value_node = self.encode(value, metadata.dict_value_meta)
            dct.entries.append(
                (
                    None if isinstance(key_node, _Omitted) else key_node,
                    None if isinstance(value_node, _Omitted) else value_node,
                )
            )

        return ClixmlObject(type_names=list(metadata.dict_types), base=dct)


class _LegacyDecoder:
    def __init__(
        self,
        serializer: Serializer,
        cipher: SessionCipher | None,
    ) -> None:
        # Converts the CLIXML nodes of one message to the ComplexObject based
        # messages and values.
        self._serializer = serializer
        self._cipher = cipher
        self._value_decoder: ValueDecoder | None = None

        # The value decoded from each object node. A <Ref> is read as the same
        # node so it resolves to the same value.
        self._objects: dict[int, t.Any] = {}
        self._decoding: set[int] = set()

    def from_clixml(
        self,
        node: ClixmlValue,
        slot: ValueMeta,
    ) -> t.Any:
        # The ValueDecoder implementation for the LegacyValueCodec.
        meta = slot.legacy_meta
        is_untyped_message = (
            isinstance(node, ClixmlObject)
            and isinstance(node._source, str)
            and type(meta) is ObjectMeta
            and meta.object is None
        )
        if not is_untyped_message:
            return self.decode(node, meta)

        # An untyped value that is the whole message, i.e. pipeline output,
        # falls back to a GenericComplexObject if it fails to deserialize as
        # a known object.
        try:
            return self.decode(node, meta)
        except SerializationError as err:
            warnings.warn("Failed to deserialize msg, trying to deserialize as generic complex object: %s" % str(err))
            self._objects = {}
            self._decoding = set()
            return self.decode(node, ObjectMeta("ObjDynamic", object=GenericComplexObject))

    def decode(
        self,
        node: ClixmlNode,
        metadata: ObjectMeta | None,
    ) -> t.Any:
        if isinstance(metadata, ValueMeta):
            return self._get_value_decoder().from_clixml(t.cast(ClixmlValue, node), metadata)

        if isinstance(node, ClixmlObject):
            node_id = id(node)
            if node_id in self._objects:
                return self._objects[node_id]

            if node_id in self._decoding:
                raise SerializationError("Cannot deserialize an object that contains a reference to itself")

            self._decoding.add(node_id)
            try:
                return self._decode(node, metadata)
            finally:
                self._decoding.discard(node_id)

        return self._decode(node, metadata)

    def _decode(
        self,
        node: ClixmlNode,
        metadata: ObjectMeta | None,
    ) -> t.Any:
        node_tag = _node_tag(node)

        # The resolved tag is set on the metadata. List entries share the
        # list's value metadata so an entry can affect how later entries are
        # deserialized. Host method call args rely on this.
        metadata = metadata or ObjectMeta()
        if metadata.tag == "*":
            metadata.tag = node_tag

        if node is None:
            return None

        elif isinstance(node, ClixmlPrimitive):
            return self._decode_primitive(node)

        obj_types = node.type_names if isinstance(node, ClixmlObject) else []

        # Not a primitive object, so try and decode the complex object from its
        # types. A bare container, like the <DCT> or <IE> of an <Obj> of a type
        # without metadata, has no types of its own so is decoded based on its
        # tag.
        resolved_meta: ObjectMeta | None = metadata
        if type(metadata) is ObjectMeta and metadata.object is None and node_tag not in _CONTAINER_TAGS:
            # fallback to GenericComplexObject if no types were defined
            if metadata.tag == "Obj" and len(obj_types) == 0:
                obj_types = ["System.Object"]

            resolved_meta = _get_type_metadata(obj_types)

        # we were unable to find the complex object type so just return the
        # XML
        obj: t.Any
        if resolved_meta is None:
            obj = _node_xml(node)
        elif resolved_meta.tag in ["Obj", "ObjDynamic"] and not isinstance(node, ClixmlObject):
            raise SerializationError("Cannot deserialize a CLIXML %s as an object" % node_tag)
        elif resolved_meta.tag == "Obj":
            obj = self._decode_obj(t.cast(ClixmlObject, node), resolved_meta)
        elif resolved_meta.tag == "ObjDynamic":
            obj = self._decode_dynamic_obj(t.cast(ClixmlObject, node), resolved_meta)
        elif resolved_meta.tag in ["LST", "IE"]:
            obj = self._decode_lst(node, resolved_meta)
        elif resolved_meta.tag == "QUE":
            obj = self._decode_que(node)
        elif resolved_meta.tag == "STK":
            obj = self._decode_stk(node)
        elif resolved_meta.tag == "DCT":
            obj = self._decode_dct(node)
        else:
            log.warning("Unknown metadata tag type '%s', failed to deserialize object", resolved_meta.tag)
            obj = _node_xml(node)

        if isinstance(node, ClixmlObject):
            self._objects[id(node)] = obj

        if isinstance(obj, ComplexObject):
            obj._xml = _node_xml(node)

        return obj

    def _get_value_decoder(self) -> ValueDecoder:
        if isinstance(self._serializer.value_codec, LegacyValueCodec):
            return self

        if self._value_decoder is None:
            self._value_decoder = self._serializer.value_codec.new_decoder(self._cipher)
        return self._value_decoder

    def _decode_primitive(
        self,
        node: ClixmlPrimitive,
    ) -> t.Any:
        tag = node.tag
        if tag == "D":
            # The decimal has always been returned as its string.
            return format(node.value, "f")

        elif tag == "SS":
            if self._cipher is None:
                # cipher is not set up so we can't decrypt the string, just
                # return the raw element
                return write_clixml_element(node)
            return decrypt_secure_string(self._cipher, node.value)

        elif tag == "PR":
            # A ProgressRecord has no metadata, it has always been returned as
            # its XML string.
            return _node_xml(node)

        return node.value

    def _decode_obj(
        self,
        node: ClixmlObject,
        metadata: ObjectMeta,
    ) -> t.Any:
        obj: t.Any = t.cast(t.Callable[[], t.Any], metadata.object)()
        self._objects[id(node)] = obj

        if node.to_string is not None:
            obj._to_string = node.to_string

        base_members: list[tuple[str | None, ClixmlValue | ClixmlMemberSet]] = []
        if node.base is not None:
            base_members.append((None, t.cast(ClixmlValue, node.base)))

        for members, properties in [
            (base_members, obj._property_sets),
            (list(node.adapted.items()), obj._adapted_properties),
            (list(node.extended.items()), obj._extended_properties),
        ]:
            for attr, property_meta in properties:
                setattr(obj, attr, self._decode_property(obj, members, property_meta))

        return obj

    def _decode_property(
        self,
        obj: ComplexObject,
        members: c.Sequence[tuple[str | None, ClixmlValue | ClixmlMemberSet]],
        metadata: ObjectMeta,
    ) -> t.Any:
        def is_named(name: str | None) -> bool:
            return metadata.name is None or name == metadata.name

        for name, member in members:
            if is_named(name) and _tag_matches(member, metadata.tag):
                return self.decode(member, metadata)

        if not metadata.optional and not any(is_named(name) and member is None for name, member in members):
            property_name = metadata.name if metadata.name is not None else "Unknown"
            obj_name = str(obj) if obj._to_string is not None else "Unknown"
            raise SerializationError(
                "Mandatory return value for '%s' was not found on object %s" % (property_name, obj_name)
            )

        return None

    def _decode_dynamic_obj(
        self,
        node: ClixmlObject,
        metadata: ObjectMeta,
    ) -> t.Any:
        obj = t.cast(GenericComplexObject, t.cast(t.Callable[[], t.Any], metadata.object)())
        self._objects[id(node)] = obj

        obj.types = list(node.type_names)
        obj.to_string = node.to_string

        if node.base is not None:
            obj.property_sets.append(self.decode(node.base, None))

        for key, value in node.adapted.items():
            obj.adapted_properties[key] = self.decode(value, None)

        for key, member in node.extended.items():
            obj.extended_properties[key] = self.decode(member, None)

        return obj

    def _decode_lst(
        self,
        node: ClixmlNode,
        metadata: ObjectMeta,
    ) -> list[t.Any]:
        value_meta = getattr(metadata, "list_value_meta", None)

        # A bare <IE> is the list itself, an <Obj> contains the list.
        list_type = node.tag if isinstance(node, ClixmlList) and node.tag in ["LST", "IE"] else "LST"
        return [self.decode(entry, value_meta) for entry in _list_entries(node, list_type)]

    def _decode_que(
        self,
        node: ClixmlNode,
    ) -> Queue[t.Any]:
        queue: Queue[t.Any] = Queue()
        for entry in _list_entries(node, "QUE"):
            queue.put(self.decode(entry, None))

        return queue

    def _decode_stk(
        self,
        node: ClixmlNode,
    ) -> list[t.Any]:
        # no native Stack object in Python so just use a list
        return [self.decode(entry, None) for entry in _list_entries(node, "STK")]

    def _decode_dct(
        self,
        node: ClixmlNode,
    ) -> dict[t.Any, t.Any]:
        dct: ClixmlDict | None = None
        if isinstance(node, ClixmlDict):
            dct = node
        elif isinstance(node, ClixmlObject) and isinstance(node.base, ClixmlDict):
            dct = node.base

        dictionary: dict[t.Any, t.Any] = {}
        for key, value in dct.entries if dct is not None else []:
            dictionary[self.decode(key, None)] = self.decode(value, None)

        return dictionary


def _get_tag_from_value(
    value: t.Any,
) -> str:
    # Get's the XML tag based on the value type, this is a simple list and
    # explicit tagging is recommended.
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
        # catch all, this probably isn't right but will not throw an error
        return "S"


def _get_type_metadata(
    obj_types: list[str],
) -> ObjectMeta | None:
    # Gets the metadata for the first known type of an object.
    structures = _TYPE_METADATA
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
            return DictionaryMeta(dict_key_meta=key_type, dict_value_meta=value_type)

        meta_factory = structures.get(obj_type)
        if meta_factory is not None:
            metadata = meta_factory()
            if is_list:
                metadata = ListMeta(list_value_meta=metadata)
            return metadata

    return None


def _node_tag(node: ClixmlNode) -> str:
    if node is None:
        return "Nil"
    elif isinstance(node, ClixmlObject):
        return "Obj"
    elif isinstance(node, (ClixmlPrimitive, ClixmlList)):
        return node.tag
    elif isinstance(node, ClixmlDict):
        return "DCT"
    else:
        return "MS"


def _node_xml(node: ClixmlNode) -> str:
    # The XML of a node, the original XML when it was read from one.
    if isinstance(node, (ClixmlObject, ClixmlMemberSet)):
        if isinstance(node._source, str):
            return node._source
        elif node._source is not None:
            return ET.tostring(node._source, encoding="utf-8", method="xml").decode()

    return ET.tostring(write_clixml_element(node), encoding="utf-8", method="xml").decode()


def _tag_matches(
    node: ClixmlValue | ClixmlMemberSet,
    tag: str,
) -> bool:
    # Whether a property node matches the metadata tag, the container types
    # are always in an <Obj>.
    if tag == "*":
        return True
    elif tag in ["Obj", "DCT", "LST", "IE", "QUE", "STK", "ObjDynamic"]:
        return isinstance(node, ClixmlObject)
    elif isinstance(node, ClixmlPrimitive):
        return node.tag == tag
    elif isinstance(node, ClixmlMemberSet):
        return tag == "MS"
    else:
        return False


def _list_entries(
    node: ClixmlNode,
    list_type: str,
) -> list[ClixmlValue]:
    # The entries of a bare list, or of the list in an object which can also
    # use the <IE> form, e.g. a System.Object[] is <Obj><IE>...</IE></Obj>.
    if isinstance(node, ClixmlList):
        return node.items if node.tag == list_type else []

    if isinstance(node, ClixmlObject) and isinstance(node.base, ClixmlList) and node.base.tag in [list_type, "IE"]:
        return node.base.items

    return []


class TaggedValue:
    def __init__(
        self,
        tag: str,
        value: t.Any,
    ) -> None:
        self.tag = tag
        self.value = value


_PackFunction = t.Callable[[_LegacyEncoder, ObjectMeta, t.Any], "ClixmlValue | _Omitted"]

_CONTAINER_TAGS = frozenset(("LST", "IE", "QUE", "STK", "DCT"))

_PACK_FUNCTIONS: dict[str, _PackFunction] = {
    # primitive types
    **{
        tag: (lambda tag: lambda s, m, d: s._encode_primitive(tag, d))(tag)
        for tag in [
            "S",
            "C",
            "B",
            "DT",
            "TS",
            "By",
            "SB",
            "U16",
            "I16",
            "U32",
            "I32",
            "U64",
            "I64",
            "Sg",
            "Db",
            "D",
            "BA",
            "G",
            "URI",
            "Version",
            "XD",
            "SBK",
        ]
    },
    "SS": lambda s, m, d: s._encode_secure_string(d),
    "Obj": _LegacyEncoder._encode_obj,
    "ObjDynamic": _LegacyEncoder._encode_dynamic_obj,
    "LST": _LegacyEncoder._encode_list,
    "IE": lambda s, m, d: s._encode_list(m, d, tag="IE"),
    "QUE": _LegacyEncoder._encode_que,
    "STK": _LegacyEncoder._encode_stk,
    "DCT": _LegacyEncoder._encode_dct,
}

# Lookup table used by the decoder, built once at import. The decoder can set
# the tag on the metadata it is given, so _TYPE_METADATA holds factories that
# create new metadata for each lookup rather than shared instances.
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
