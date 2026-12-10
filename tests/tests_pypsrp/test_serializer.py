import datetime
import typing as t
import uuid
import xml.etree.ElementTree as ET
from queue import Empty, Queue

import pytest

from pypsrp.complex_objects import (
    ComplexObject,
    GenericComplexObject,
    ListMeta,
    ObjectMeta,
    StackMeta,
)
from pypsrp.exceptions import SerializationError
from pypsrp.serializer import Serializer, TaggedValue

from . import assert_xml_diff

# The assembly qualified name suffix PowerShell 5.1 uses for mscorlib types.
MSCORLIB = "mscorlib, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089"


class TestSerializer:
    @pytest.mark.parametrize(
        "input_val, expected",
        [
            ["0123456789abcdefghijklmnopqrstuvwxyz_", "0123456789abcdefghijklmnopqrstuvwxyz_"],
            ["actual_x000A_string\nnewline", "actual_x005F_x000A_string_x000A_newline"],
            ["treble clef %s" % b"\xd8\x34\xdd\x1e".decode("utf-16-be"), "treble clef _xD834__xDD1E_"],
            [None, None],
            ["upper_X000a_string\nnewline", "upper_x005F_X000a_string_x000A_newline"],
            ["printable_x000A_ascii", "printable_x005F_x000A_ascii"],
            ["no underscore or controls", "no underscore or controls"],
            ["c1 control \x85 and del \x7f", "c1 control _x0085_ and del _x007F_"],
            ["non-ascii \u00e9 only", "non-ascii \u00e9 only"],
            ["lone surrogate \udd1e", "lone surrogate _xDD1E_"],
            ["", ""],
        ],
    )
    def test_serialize_string(self, input_val: str | None, expected: str | None) -> None:
        serializer = Serializer()

        actual_serial = serializer._serialize_string(input_val)
        assert actual_serial == expected
        actual_deserial = serializer._deserialize_string(actual_serial)
        assert actual_deserial == (input_val or "")

    @pytest.mark.parametrize(
        "data, expected",
        [
            ["a", "<S>a</S>"],
            ["a", "<S>a</S>"],
            [1, "<I32>1</I32>"],
            [True, "<B>true</B>"],
            [False, "<B>false</B>"],
            [10.0323, "<Db>10.0323</Db>"],
            [2**31 - 1, "<I32>2147483647</I32>"],
            [-(2**31), "<I32>-2147483648</I32>"],
            [2**31, "<I64>2147483648</I64>"],
            [-(2**31) - 1, "<I64>-2147483649</I64>"],
            [2**63 - 1, "<I64>9223372036854775807</I64>"],
            [-(2**63), "<I64>-9223372036854775808</I64>"],
            [uuid.UUID(bytes=b"\x00" * 16), "<G>00000000-0000-0000-0000-000000000000</G>"],
            [TaggedValue("U32", 1), "<U32>1</U32>"],
        ],
    )
    def test_serialize_primitives(self, data: t.Any, expected: str) -> None:
        serializer = Serializer()

        actual = serializer.serialize(data)

        assert actual is not None
        actual_xml = ET.tostring(actual).decode()
        assert actual_xml == expected

        deserial_actual = serializer.deserialize(actual)
        if isinstance(data, TaggedValue):
            data = data.value
        assert deserial_actual == data

    @pytest.mark.parametrize(
        "data, expected",
        [
            # Decimal is deserialized as the raw string
            [2**63, "<D>9223372036854775808</D>"],
            [-(2**96) + 1, "<D>-79228162514264337593543950335</D>"],
            [2**96, "<Db>79228162514264337593543950336</Db>"],
            [
                datetime.datetime(2024, 1, 2, 3, 4, 5, 123456),
                "<DT>2024-01-02T03:04:05.123456</DT>",
            ],
            [
                datetime.datetime(2024, 1, 2, 3, 4, 5, tzinfo=datetime.timezone(datetime.timedelta(hours=10))),
                "<DT>2024-01-02T03:04:05+10:00</DT>",
            ],
            [
                datetime.datetime(2024, 1, 2, 3, 4, 5, 123456, tzinfo=datetime.timezone.utc),
                "<DT>2024-01-02T03:04:05.123456Z</DT>",
            ],
            [
                datetime.datetime(2024, 1, 2, 3, 4, 5, tzinfo=datetime.timezone(datetime.timedelta(0))),
                "<DT>2024-01-02T03:04:05Z</DT>",
            ],
            # A zero offset that is not UTC, like London in winter, keeps the offset
            [
                datetime.datetime(2024, 1, 2, 3, 4, 5, tzinfo=datetime.timezone(datetime.timedelta(0), "GMT")),
                "<DT>2024-01-02T03:04:05+00:00</DT>",
            ],
        ],
    )
    def test_serialize_inferred_tag(self, data: t.Any, expected: str) -> None:
        actual = Serializer().serialize(data)
        assert actual is not None
        assert ET.tostring(actual).decode() == expected

    def test_serialize_dt_string_with_name(self) -> None:
        actual = Serializer().serialize("2024-01-02T03:04:05Z", ObjectMeta("DT", name="Date"))
        assert actual is not None
        assert ET.tostring(actual).decode() == '<DT N="Date">2024-01-02T03:04:05Z</DT>'

    @pytest.mark.parametrize(
        "value",
        [
            "2024-01-02T03:04:05.1234567",  # Unspecified
            "2024-01-02T03:04:05.1234567Z",  # Utc
            "2024-01-02T03:04:05.1234567+10:00",  # Local
        ],
    )
    def test_deserialize_dt_round_trip(self, value: str) -> None:
        # A DateTime from the server is returned as the raw string, sending it
        # back keeps the same Kind and the full 100ns precision.
        serializer = Serializer()
        actual = serializer.deserialize("<DT>%s</DT>" % value)
        assert actual == value

        element = serializer.serialize(actual, ObjectMeta("DT"))
        assert element is not None
        assert ET.tostring(element).decode() == "<DT>%s</DT>" % value

    def test_serialize_to_string_tag(self) -> None:
        serializer = Serializer()
        actual = serializer.serialize("a<b_x000A_", ObjectMeta("ToString"))
        assert actual is not None
        assert ET.tostring(actual).decode() == "<ToString>a&lt;b_x005F_x000A_</ToString>"
        assert serializer.deserialize(actual) == "a<b_x000A_"

    def test_serialize_byte_string_py3(self) -> None:
        serialzier = Serializer()
        expected = "<BA>YWJj</BA>"
        actual = serialzier.serialize(b"abc")
        assert actual is not None
        actual_xml = ET.tostring(actual).decode()
        assert actual_xml == expected

    def test_serialize_queue(self) -> None:
        serializer = Serializer()
        data: Queue[str] = Queue()
        data.put("0")
        data.put("1")
        data.put("2")
        expected = (
            '<Obj RefId="0"><TN RefId="0"><T>System.Collections.Queue</T>'
            "<T>System.Object</T></TN>"
            "<QUE><S>0</S><S>1</S><S>2</S></QUE></Obj>"
        )
        actual = serializer.serialize(data)
        assert actual is not None
        actual_xml = ET.tostring(actual).decode()
        assert actual_xml == expected
        assert list(data.queue) == ["0", "1", "2"]

        deserial_actual = serializer.deserialize(actual)
        assert isinstance(deserial_actual, Queue)
        assert deserial_actual.get() == "0"
        assert deserial_actual.get() == "1"
        assert deserial_actual.get() == "2"
        with pytest.raises(Empty):
            deserial_actual.get(block=False)

    def test_serialize_stack(self) -> None:
        # Python doesn't have a native type so serializing a list will reverse
        # the entries as a stack is last in first out. When deserializing we
        # don't reverse the entries as .pop(0) should return the last entry
        serializer = Serializer()
        data = []
        data.append("0")
        data.append("1")
        data.append("2")
        expected = (
            '<Obj RefId="0"><TN RefId="0"><T>System.Collections.Stack</T>'
            "<T>System.Object</T></TN>"
            "<STK><S>2</S><S>1</S><S>0</S></STK></Obj>"
        )

        actual = serializer.serialize(data, StackMeta())

        assert actual is not None
        actual_xml = ET.tostring(actual).decode()
        assert actual_xml == expected
        assert data == ["0", "1", "2"]

        deserial_actual = serializer.deserialize(actual)
        assert deserial_actual == ["2", "1", "0"]

    def test_serialize_list(self) -> None:
        serializer = Serializer()
        data = []
        data.append("0")
        data.append("1")
        data.append("2")
        expected = (
            '<Obj RefId="0"><TN RefId="0"><T>System.Object[]</T>'
            "<T>System.Array</T><T>System.Object</T></TN>"
            "<LST><S>0</S><S>1</S><S>2</S></LST></Obj>"
        )

        actual = serializer.serialize(data)

        assert actual is not None
        actual_xml = ET.tostring(actual).decode()
        assert actual_xml == expected

        deserial_actual = serializer.deserialize(actual)
        assert deserial_actual == ["0", "1", "2"]

    def test_serialize_list_as_ie(self) -> None:
        serializer = Serializer()
        data = []
        data.append("0")
        data.append("1")
        data.append("2")
        expected = (
            '<Obj RefId="0"><TN RefId="0"><T>System.Object[]</T>'
            "<T>System.Array</T><T>System.Object</T></TN>"
            "<IE><S>0</S><S>1</S><S>2</S></IE></Obj>"
        )

        actual = serializer.serialize(data, ListMeta("IE"))

        assert actual is not None
        actual_xml = ET.tostring(actual).decode()
        assert actual_xml == expected

    def test_serialize_secure_string_no_cipher(self) -> None:
        serializer = Serializer()
        with pytest.raises(SerializationError) as err:
            serializer._serialize_secure_string("")
        assert str(err.value) == "Cannot generate secure string as cipher is not initialised"

    def test_deserialize_secure_string_no_cipher(self) -> None:
        serializer = Serializer()
        # should just return the input var
        actual = serializer._deserialize_secure_string("a")  # pyright: ignore[reportArgumentType]
        assert actual == "a"

    def test_serialize_dynamic_obj(self) -> None:
        serializer = Serializer()
        expected = '<Obj RefId="0"><MS><S N="key">value</S></MS></Obj>'
        obj = GenericComplexObject()
        obj.extended_properties["key"] = "value"
        actual = serializer.serialize(obj)
        assert actual is not None
        actual_xml = ET.tostring(actual).decode()
        assert actual_xml == expected

    def test_serialize_dynamic_complex(self) -> None:
        serializer = Serializer()
        expected = (
            '<Obj RefId="0"><TN RefId="0">'
            "<T>System.Management.Automation.PSCustomObject</T>"
            "<T>System.Object</T></TN><ToString>to string value</ToString>"
            '<I32>1</I32><S>2</S><MS><S N="extended_key">extended</S></MS>'
            '<Props><S N="adapted_key">adapted</S></Props></Obj>'
        )

        obj = GenericComplexObject()
        obj.types = ["System.Management.Automation.PSCustomObject", "System.Object"]
        obj.extended_properties["extended_key"] = "extended"
        obj.adapted_properties["adapted_key"] = "adapted"
        obj.property_sets = [1, "2"]
        obj.to_string = "to string value"

        actual = serializer.serialize(obj)

        assert actual is not None
        actual_xml = ET.tostring(actual).decode()
        assert actual_xml == expected

    def test_deserialize_obj_no_types(self) -> None:
        serializer = Serializer()
        xml = '<Obj RefId="0"><MS><S N="key">value</S></MS></Obj>'
        actual = serializer.deserialize(xml)
        assert isinstance(actual, GenericComplexObject)
        assert actual.adapted_properties == {}
        assert actual.extended_properties == {"key": "value"}
        assert actual.property_sets == []
        assert actual.to_string is None
        assert actual.types == []

    def test_deserialize_obj_missing_prop(self) -> None:
        class SerialObject(ComplexObject):
            def __init__(self, **kwargs: t.Any) -> None:
                super(SerialObject, self).__init__()
                self._types = ["System.Test", "System.Object"]
                self._extended_properties = (("man_prop", ObjectMeta("S", optional=False)),)
                self.man_prop = kwargs.get("man_prop")

        serializer = Serializer()
        xml = '<Obj RefId="0"><TN RefId="0"><T>System.Test</T><T>System.Object</T></TN><MS /></Obj>'
        with pytest.raises(SerializationError) as err:
            serializer.deserialize(xml, ObjectMeta("Obj", object=SerialObject))
        assert str(err.value) == "Mandatory return value for 'Unknown' was not found on object Unknown"

    def test_deserialize_obj_missing_prop_names(self) -> None:
        class SerialObject(ComplexObject):
            def __init__(self, **kwargs: t.Any) -> None:
                super(SerialObject, self).__init__()
                self._types = ["System.Test", "System.Object"]
                self._extended_properties = (("man_prop", ObjectMeta("S", name="key", optional=False)),)
                self.man_prop = kwargs.get("man_prop")

        serializer = Serializer()
        xml = (
            '<Obj RefId="0"><TN RefId="0"><T>System.Test</T>'
            "<T>System.Object</T></TN><ToString>obj</ToString><MS /></Obj>"
        )
        with pytest.raises(SerializationError) as err:
            serializer.deserialize(xml, ObjectMeta("Obj", object=SerialObject))
        assert str(err.value) == "Mandatory return value for 'key' was not found on object obj"

    def test_deserialize_dynamic_obj_type_ref(self) -> None:
        serializer = Serializer()
        xml1 = (
            '<Obj RefId="0"><TN RefId="0">'
            "<T>System.Management.Automation.PSCustomObject</T>"
            "<T>System.Object</T></TN><ToString>to string value</ToString>"
            '<I32>1</I32><S>2</S><MS><S N="extended_key">extended</S></MS>'
            '<Props><S N="adapted_key">adapted</S></Props></Obj>'
        )
        xml2 = (
            '<Obj RefId="2"><TNRef RefId="0" />'
            "<ToString>to string value 2</ToString>"
            '<I32>1</I32><S>2</S><MS><S N="extended_key">extended</S></MS>'
            '<Props><S N="adapted_key">adapted</S></Props></Obj>'
        )
        serializer.deserialize(xml1)
        actual = serializer.deserialize(xml2, clear=False)
        assert str(actual) == "to string value 2"
        assert actual.types == ["System.Management.Automation.PSCustomObject", "System.Object"]

    def test_deserialize_empty_string(self) -> None:
        serializer = Serializer()
        actual = serializer.deserialize("")
        assert actual == ""

    def test_deserialize_unknown_tag(self) -> None:
        serializer = Serializer()
        xml = """<Obj N="Value" RefId="14">
    <MS>
        <S N="T">System.Management.Automation.Host.Size</S>
        <Obj N="V" RefId="15">
            <MS>
                <I32 N="height">50</I32>
                <I32 N="width">60</I32>
            </MS>
        </Obj>
    </MS>
</Obj>"""
        actual = serializer.deserialize(xml, ObjectMeta("fake", object=GenericComplexObject))
        assert actual == xml

    def test_deserialize_unknown_tag_from_element(self) -> None:
        serializer = Serializer()
        xml = '<Obj N="Value" RefId="14"><MS><I32 N="height">50</I32></MS></Obj>'
        actual = serializer.deserialize(ET.fromstring(xml), ObjectMeta("fake", object=GenericComplexObject))
        assert actual == xml

    def test_deserialize_complex_object_xml_from_element(self) -> None:
        serializer = Serializer()
        xml = (
            '<Obj RefId="0"><TN RefId="0"><T>System.Object</T></TN><ToString>value</ToString>'
            '<MS><S N="key">value</S></MS></Obj>'
        )
        actual = serializer.deserialize(ET.fromstring(xml))
        assert isinstance(actual, GenericComplexObject)
        assert actual.extended_properties == {"key": "value"}
        assert actual._xml == xml

    def test_deserialize_complex_object_xml_from_string(self) -> None:
        serializer = Serializer()
        xml = """<Obj RefId="0">
    <TN RefId="0"><T>System.Object</T></TN>
    <MS><S N="key">value</S></MS>
</Obj>"""
        actual = serializer.deserialize(xml)
        assert isinstance(actual, GenericComplexObject)
        assert actual._xml == xml

    @pytest.mark.parametrize(
        "value, expected",
        [
            ["", ""],
            ["plain string", "plain string"],
            ["under_score _x not escaped", "under_score _x not escaped"],
            ["_x000A_", "\n"],
            ["a_x005F_x000A_b", "a_x000A_b"],
            # The x and hex digits are case insensitive
            ["_X000a_", "\n"],
            # Not an escape, the hex digits are invalid or too few/many
            ["my_xpath_query", "my_xpath_query"],
            ["_xtest_", "_xtest_"],
            ["_x004_", "_x004_"],
            ["_x00410_", "_x00410_"],
            ["__x0041_", "_A"],
            ["_x0041__x0042_", "AB"],
            # Surrogate pair escapes join into the char they represent
            ["_xD834__xDD1E_", "\U0001d11e"],
            ["_xd83c__xdf55_ and _xD834_", "\U0001f355 and \ud834"],
            ["_xDD1E__xD834_", "\udd1e\ud834"],
            # The 8 hex digit form is not decoded, PowerShell never produces it
            ["_x0001F355_", "_x0001F355_"],
            # The escape is matched on chars, not the UTF-16 bytes of other
            # chars like these CJK chars
            ["䄀开砀　　　　彁", "䄀开砀　　　　彁"],
            ["䄀开砀　　　　彁_x000A_", "䄀开砀　　　　彁\n"],
        ],
    )
    def test_deserialize_string_escapes(self, value: str, expected: str) -> None:
        serializer = Serializer()
        assert serializer._deserialize_string(value) == expected

    def test_serialize_does_not_mutate_metadata(self) -> None:
        serializer = Serializer()
        meta = ObjectMeta()

        int_element = serializer.serialize(1, meta)
        str_element = serializer.serialize("a", meta)

        assert int_element is not None and int_element.tag == "I32"
        assert str_element is not None and str_element.tag == "S"
        assert meta.tag == "*"

    def test_serialize_list_shared_value_meta(self) -> None:
        serializer = Serializer()
        meta = ListMeta()

        actual = serializer.serialize([1, "a", True], meta)

        assert actual is not None
        assert [e.tag for e in actual.findall("LST/*")] == ["I32", "S", "B"]
        assert meta.list_value_meta.tag == "*"

    def test_deserialize_list_value_meta_set_by_entries(self) -> None:
        # An untyped Obj after a primitive in the same list is returned as the
        # raw XML string. The WriteProgress host call relies on this for its
        # ProgressRecord argument.
        serializer = Serializer()
        obj_xml = '<Obj RefId="1"><MS><S N="Activity">activity</S></MS></Obj>'
        xml = '<Obj RefId="0"><LST><I32>1</I32>%s</LST></Obj>' % obj_xml

        actual = serializer.deserialize(xml, ListMeta())
        assert actual == [1, obj_xml]

    def test_deserialize_type_metadata_not_shared(self) -> None:
        # The metadata for known types must be new for each lookup so a list
        # does not affect later lists of the same type.
        serializer = Serializer()
        obj_xml = '<Obj RefId="1"><MS><S N="Activity">activity</S></MS></Obj>'
        tn = '<TN RefId="0"><T>System.Collections.ArrayList</T><T>System.Object</T></TN>'

        first = serializer.deserialize('<Obj RefId="0">%s<LST><I32>1</I32>%s</LST></Obj>' % (tn, obj_xml))
        assert first == [1, obj_xml]

        second = serializer.deserialize('<Obj RefId="0">%s<LST>%s</LST></Obj>' % (tn, obj_xml))
        assert len(second) == 1
        assert isinstance(second[0], GenericComplexObject)
        assert second[0].extended_properties == {"Activity": "activity"}

    def test_serialize_circualr_reference(self) -> None:
        serializer = Serializer()
        obj = GenericComplexObject()
        obj.types = [
            "Microsoft.Exchange.Data.Directory.ADObjectId",
            "Microsoft.Exchange.Data.ObjectId",
            "System.Object",
        ]
        obj.to_string = "com"
        obj.adapted_properties = {
            "OrgHierarchyToIgnore": None,
            "IsDeleted": False,
            "Parent": None,
            "Depth": 0,
            "DistinguishedName": "DC=com",
            "IsRelativeDn": False,
            "DomainId": obj,
            "Name": "com",
            "SecurityIdentifierString": None,
        }
        obj.property_sets.append("abc")
        obj.property_sets.append(obj)

        expected = (
            '<Obj RefId="0"><TN RefId="0"><T>Microsoft.Exchange.Data.'
            "Directory.ADObjectId</T><T>Microsoft.Exchange.Data.ObjectId</T>"
            "<T>System.Object</T></TN><ToString>com</ToString><S>abc</S>"
            '<Ref RefId="0" /><Props><I32 N="Depth">0</I32>'
            '<S N="DistinguishedName">DC=com</S>'
            '<Ref N="DomainId" RefId="0" /><B N="IsDeleted">false</B>'
            '<B N="IsRelativeDn">false</B><S N="Name">com</S>'
            '<Nil N="OrgHierarchyToIgnore" /><Nil N="Parent" />'
            '<Nil N="SecurityIdentifierString" /></Props></Obj>'
        )
        actual = serializer.serialize(obj)
        assert actual is not None
        actual_xml = ET.tostring(actual).decode()
        assert_xml_diff(actual_xml, expected)

    def test_deserialize_circular_reference(self) -> None:
        serializer = Serializer()
        xml = """<Obj N="DomainId" RefId="44">
    <TN RefId="6">
        <T>Microsoft.Exchange.Data.Directory.ADObjectId</T>
        <T>Microsoft.Exchange.Data.ObjectId</T>
        <T>System.Object</T>
    </TN>
    <ToString>com</ToString>
    <Props>
        <Nil N="OrgHierarchyToIgnore"/>
        <B N="IsDeleted">false</B>
        <Nil N="Parent"/>
        <I32 N="Depth">0</I32>
        <S N="DistinguishedName">DC=com</S>
        <B N="IsRelativeDn">false</B>
        <Ref N="DomainId" RefId="44"/>
        <S N="Name">com</S>
        <Nil N="SecurityIdentifierString"/>
    </Props>
</Obj>"""
        actual = serializer.deserialize(xml)
        assert str(actual) == "com"
        assert str(actual.adapted_properties["DomainId"]) == "com"
        assert actual.adapted_properties["DomainId"].types == [
            "Microsoft.Exchange.Data.Directory.ADObjectId",
            "Microsoft.Exchange.Data.ObjectId",
            "System.Object",
        ]

    def test_deserialize_ie_list(self) -> None:
        serializer = Serializer()
        xml = "<IE><S>0</S><S>1</S><S>2</S></IE>"

        actual = serializer.deserialize(xml)
        assert actual == ["0", "1", "2"]

    def test_deserialize_ie_list_in_obj(self) -> None:
        # A System.Object[] is serialized as an Obj wrapped IE list.
        serializer = Serializer()
        xml = (
            '<Obj RefId="0"><TN RefId="0"><T>System.Object[]</T>'
            "<T>System.Array</T><T>System.Object</T></TN>"
            "<IE><S>0</S><S>1</S><S>2</S></IE></Obj>"
        )

        actual = serializer.deserialize(xml)
        assert actual == ["0", "1", "2"]

    def test_deserialize_ie_list_registers_ref_ids(self) -> None:
        # Objects inside an IE list must be registered so a later Ref to them
        # resolves, see https://github.com/jborean93/pypsrp/issues/155
        serializer = Serializer()
        xml = """<Obj RefId="0">
    <TN RefId="0">
        <T>System.Management.Automation.PSObject</T>
        <T>System.Object</T>
    </TN>
    <Props>
        <Obj N="Cultures" RefId="17">
            <TN RefId="17">
                <T>System.Object[]</T>
                <T>System.Array</T>
                <T>System.Object</T>
            </TN>
            <IE>
                <Obj RefId="18">
                    <TN RefId="18">
                        <T>System.Globalization.CultureInfo</T>
                        <T>System.Object</T>
                    </TN>
                    <ToString>en-US</ToString>
                </Obj>
            </IE>
        </Obj>
        <Ref N="UICulture" RefId="18"/>
    </Props>
</Obj>"""

        actual = serializer.deserialize(xml)
        assert str(actual.adapted_properties["UICulture"]) == "en-US"
        assert str(actual.adapted_properties["Cultures"][0]) == "en-US"

    def test_deserialize_ie_in_unknown_type_registers_ref_ids(self) -> None:
        # The shape from https://github.com/jborean93/pypsrp/issues/155, an
        # enumerable that isn't an IList is serialized as an Obj of its own
        # type with an IE child. The type is unknown so it becomes a
        # GenericComplexObject with the entries in property_sets.
        serializer = Serializer()
        xml = """<Obj RefId="0">
    <TN RefId="0">
        <T>Microsoft.SharePoint.SPWeb</T>
        <T>System.Object</T>
    </TN>
    <Props>
        <Obj N="SupportedUICultures" RefId="17">
            <TN RefId="17">
                <T>System.Collections.Generic.Dictionary`2+ValueCollection[[System.Int32, mscorlib, Version=4.0.0.0,
                    Culture=neutral, PublicKeyToken=b77a5c561934e089],[System.Globalization.CultureInfo, mscorlib,
                    Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089]]
                </T>
                <T>System.Object</T>
            </TN>
            <IE>
                <Obj RefId="18">
                    <TN RefId="18">
                        <T>System.Globalization.CultureInfo</T>
                        <T>System.Object</T>
                    </TN>
                    <ToString>en-US</ToString>
                    <Props>
                        <I32 N="LCID">1033</I32>
                        <S N="Name">en-US</S>
                        <S N="DisplayName">English (United States)</S>
                        <S N="IetfLanguageTag">en-US</S>
                        <S N="ThreeLetterISOLanguageName">eng</S>
                        <S N="ThreeLetterWindowsLanguageName">ENU</S>
                        <S N="TwoLetterISOLanguageName">en</S>
                    </Props>
                </Obj>
            </IE>
            <Props>
                <I32 N="Count">1</I32>
            </Props>
        </Obj>
        <Ref N="UICulture" RefId="18"/>
    </Props>
</Obj>"""

        actual = serializer.deserialize(xml)
        cultures = actual.adapted_properties["SupportedUICultures"]
        assert isinstance(cultures, GenericComplexObject)
        assert cultures.adapted_properties["Count"] == 1
        assert len(cultures.property_sets) == 1
        assert [str(c) for c in cultures.property_sets[0]] == ["en-US"]
        assert actual.adapted_properties["UICulture"] is cultures.property_sets[0][0]

    @pytest.mark.parametrize(
        "type_name, tag, entries, expected",
        [
            (
                "System.Collections.Specialized.OrderedDictionary",
                "DCT",
                '<En><S N="Key">a</S><I32 N="Value">1</I32></En>',
                {"a": 1},
            ),
            (
                f"System.Collections.Generic.SortedDictionary`2[[System.String, {MSCORLIB}],[System.Int32, {MSCORLIB}]]",
                "DCT",
                '<En><S N="Key">a</S><I32 N="Value">1</I32></En>',
                {"a": 1},
            ),
            (
                f"System.Collections.Generic.Stack`1[[System.Int32, {MSCORLIB}]]",
                "STK",
                "<I32>2</I32><I32>1</I32>",
                [2, 1],
            ),
            (
                f"System.Collections.Generic.Queue`1[[System.Int32, {MSCORLIB}]]",
                "QUE",
                "<I32>1</I32><I32>2</I32>",
                [1, 2],
            ),
            (
                "System.Collections.Specialized.StringCollection",
                "LST",
                "<S>x</S>",
                ["x"],
            ),
            (
                f"System.Collections.Generic.HashSet`1[[System.Int32, {MSCORLIB}]]",
                "IE",
                "<I32>1</I32><I32>2</I32>",
                [1, 2],
            ),
        ],
    )
    def test_deserialize_container_in_unknown_type(
        self,
        type_name: str,
        tag: str,
        entries: str,
        expected: t.Any,
    ) -> None:
        # Captured from PowerShell 5.1, a container type without metadata in
        # pypsrp is a GenericComplexObject with the deserialized entries as the
        # first property set rather than the raw XML string.
        serializer = Serializer()
        xml = '<Obj RefId="0"><TN RefId="0"><T>%s</T><T>System.Object</T></TN><%s>%s</%s></Obj>' % (
            type_name,
            tag,
            entries,
            tag,
        )

        actual = serializer.deserialize(xml)
        assert isinstance(actual, GenericComplexObject)
        assert actual.types == [type_name, "System.Object"]
        assert len(actual.property_sets) == 1

        value = actual.property_sets[0]
        if isinstance(value, Queue):
            value = list(value.queue)
        assert value == expected

    def test_deserialize_container_in_unknown_type_registers_ref_ids(self) -> None:
        # Captured from PowerShell 5.1 for
        # $o = [pscustomobject]@{ Name = "shared" }; [pscustomobject]@{ D = [ordered]@{ x = $o }; R = $o }
        serializer = Serializer()
        xml = (
            '<Obj RefId="0"><TN RefId="0"><T>System.Management.Automation.PSCustomObject</T><T>System.Object</T>'
            '</TN><MS><Obj N="D" RefId="1"><TN RefId="1"><T>System.Collections.Specialized.OrderedDictionary</T>'
            '<T>System.Object</T></TN><DCT><En><S N="Key">x</S><Obj N="Value" RefId="2"><TNRef RefId="0" /><MS>'
            '<S N="Name">shared</S></MS></Obj></En></DCT></Obj><Ref N="R" RefId="2" /></MS></Obj>'
        )

        actual = serializer.deserialize(xml)
        shared = actual.extended_properties["R"]
        assert shared.extended_properties["Name"] == "shared"
        assert actual.extended_properties["D"].property_sets[0] == {"x": shared}

    def test_deserialize_dct(self) -> None:
        serializer = Serializer()
        xml = '<DCT><En><S N="Key">a</S><I32 N="Value">1</I32></En></DCT>'

        actual = serializer.deserialize(xml)
        assert actual == {"a": 1}
