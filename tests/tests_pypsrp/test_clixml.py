import decimal
import uuid
import xml.etree.ElementTree as ET

import pytest

from pypsrp._clixml import (
    ClixmlDict,
    ClixmlList,
    ClixmlMemberSet,
    ClixmlObject,
    ClixmlPrimitive,
    ClixmlProgressRecord,
    read_clixml,
    write_clixml,
)
from pypsrp.exceptions import SerializationError

# The expected XML from PowerShell 5.1 Export-Clixml, the whitespace is
# removed so it can be compared with what the writer outputs.
PS_NESTED_MEMBER_SET = (
    '<Obj RefId="0"><TN RefId="0">'
    "<T>System.Management.Automation.PSCustomObject</T><T>System.Object</T></TN>"
    '<MS><S N="Plain">x</S><MS N="Custom"><I32 N="One">1</I32><I32 N="Two">2</I32>'
    '<MS N="Inner"><I32 N="Deep">3</I32></MS></MS></MS></Obj>'
)

PS_ESCAPING = (
    '<Obj RefId="0"><TN RefId="0">'
    "<T>Type_x005F_x0041__x0001_</T>"
    "<T>System.Management.Automation.PSCustomObject</T><T>System.Object</T></TN>"
    "<MS>"
    '<S N="tab_x0009_here _x005F_x0041_ ctl_x0001_">key test</S>'
    "<SBK N=\"SBK\">'tab_x0009_here _x005F_x0041_ ctl_x0001_'</SBK>"
    '<URI N="URI">http://host/_x005F_x0041_</URI>'
    '<XD N="XD">&lt;a&gt;_x005F_x0041_&lt;/a&gt;</XD>'
    '<S N="S">tab_x0009_here _x005F_x0041_ ctl_x0001_</S>'
    '<C N="C">95</C>'
    '<Version N="Ver">1.2.3.4</Version>'
    "</MS></Obj>"
)

ESCAPED_VALUE = "tab\there _x0041_ ctl\x01"


def test_read_nested_member_set() -> None:
    actual = read_clixml(PS_NESTED_MEMBER_SET)

    assert isinstance(actual, ClixmlObject)
    assert actual.type_names == ["System.Management.Automation.PSCustomObject", "System.Object"]
    assert actual.base is None
    assert actual.adapted == {}
    assert actual.extended == {
        "Plain": ClixmlPrimitive("S", "x"),
        "Custom": ClixmlMemberSet(
            {
                "One": ClixmlPrimitive("I32", 1),
                "Two": ClixmlPrimitive("I32", 2),
                "Inner": ClixmlMemberSet({"Deep": ClixmlPrimitive("I32", 3)}),
            }
        ),
    }


def test_write_nested_member_set() -> None:
    value = ClixmlObject(
        type_names=["System.Management.Automation.PSCustomObject", "System.Object"],
        extended={
            "Plain": ClixmlPrimitive("S", "x"),
            "Custom": ClixmlMemberSet(
                {
                    "One": ClixmlPrimitive("I32", 1),
                    "Two": ClixmlPrimitive("I32", 2),
                    "Inner": ClixmlMemberSet({"Deep": ClixmlPrimitive("I32", 3)}),
                }
            ),
        },
    )
    assert write_clixml(value) == PS_NESTED_MEMBER_SET


def test_read_escaping() -> None:
    actual = read_clixml(PS_ESCAPING)

    assert isinstance(actual, ClixmlObject)
    assert actual.type_names[0] == "Type_x0041_\x01"
    assert actual.extended == {
        ESCAPED_VALUE: ClixmlPrimitive("S", "key test"),
        "SBK": ClixmlPrimitive("SBK", "'%s'" % ESCAPED_VALUE),
        "URI": ClixmlPrimitive("URI", "http://host/_x0041_"),
        "XD": ClixmlPrimitive("XD", "<a>_x0041_</a>"),
        "S": ClixmlPrimitive("S", ESCAPED_VALUE),
        "C": ClixmlPrimitive("C", "_"),
        "Ver": ClixmlPrimitive("Version", "1.2.3.4"),
    }


def test_write_escaping() -> None:
    value = ClixmlObject(
        type_names=["Type_x0041_\x01", "System.Management.Automation.PSCustomObject", "System.Object"],
        extended={
            ESCAPED_VALUE: ClixmlPrimitive("S", "key test"),
            "SBK": ClixmlPrimitive("SBK", "'%s'" % ESCAPED_VALUE),
            "URI": ClixmlPrimitive("URI", "http://host/_x0041_"),
            "XD": ClixmlPrimitive("XD", "<a>_x0041_</a>"),
            "S": ClixmlPrimitive("S", ESCAPED_VALUE),
            "C": ClixmlPrimitive("C", "_"),
            "Ver": ClixmlPrimitive("Version", "1.2.3.4"),
        },
    )
    assert write_clixml(value) == PS_ESCAPING


@pytest.mark.parametrize(
    "xml, expected",
    [
        ("<B>true</B>", ClixmlPrimitive("B", True)),
        ("<I64>-1</I64>", ClixmlPrimitive("I64", -1)),
        ("<U64>18446744073709551615</U64>", ClixmlPrimitive("U64", 18446744073709551615)),
        ("<Db>1.5</Db>", ClixmlPrimitive("Db", 1.5)),
        ("<D>1.10</D>", ClixmlPrimitive("D", decimal.Decimal("1.10"))),
        ("<BA>AQI=</BA>", ClixmlPrimitive("BA", b"\x01\x02")),
        (
            "<G>00000000-0000-0000-0000-000000000001</G>",
            ClixmlPrimitive("G", uuid.UUID(int=1)),
        ),
        ("<DT>2024-01-01T00:00:00Z</DT>", ClixmlPrimitive("DT", "2024-01-01T00:00:00Z")),
        ("<TS>PT1S</TS>", ClixmlPrimitive("TS", "PT1S")),
        ("<C>65</C>", ClixmlPrimitive("C", "A")),
        ("<S />", ClixmlPrimitive("S", "")),
        ("<Nil />", None),
    ],
)
def test_primitive_round_trip(xml: str, expected: ClixmlPrimitive | None) -> None:
    actual = read_clixml(xml)
    assert actual == expected
    assert write_clixml(actual) == xml


def test_write_char_not_single_code_unit() -> None:
    with pytest.raises(SerializationError):
        write_clixml(ClixmlPrimitive("C", "ab"))

    with pytest.raises(SerializationError):
        write_clixml(ClixmlPrimitive("C", "\U0001f600"))


def test_progress_record_round_trip() -> None:
    xml = (
        "<PR><AV>activity _x0009_</AV><AI>1</AI><Nil /><PI>-1</PI><PC>50</PC>"
        "<T>Processing</T><SR>-1</SR><SD>status</SD></PR>"
    )
    actual = read_clixml(xml)
    assert actual == ClixmlPrimitive(
        "PR",
        ClixmlProgressRecord(
            activity="activity \t",
            activity_id=1,
            current_operation=None,
            parent_activity_id=-1,
            percent_complete=50,
            record_type="Processing",
            seconds_remaining=-1,
            status_description="status",
        ),
    )
    assert write_clixml(actual) == xml


def test_object_base_values() -> None:
    xml = (
        '<Obj RefId="0"><TN RefId="0"><T>System.Collections.Hashtable</T><T>System.Object</T></TN>'
        '<DCT><En><S N="Key">a</S><Obj RefId="1" N="Value"><TN RefId="1">'
        "<T>System.Collections.ArrayList</T><T>System.Object</T></TN>"
        "<LST><I32>1</I32><Nil /></LST></Obj></En></DCT></Obj>"
    )
    actual = read_clixml(xml)

    assert isinstance(actual, ClixmlObject)
    assert isinstance(actual.base, ClixmlDict)
    key, value = actual.base.entries[0]
    assert key == ClixmlPrimitive("S", "a")
    assert isinstance(value, ClixmlObject)
    assert isinstance(value.base, ClixmlList)
    assert value.base.tag == "LST"
    assert value.base.items == [ClixmlPrimitive("I32", 1), None]

    assert write_clixml(actual) == xml


def test_read_ref_and_type_ref() -> None:
    xml = (
        '<Obj RefId="0"><TN RefId="0"><T>Foo</T><T>System.Object</T></TN><MS>'
        '<Obj N="a" RefId="1"><TNRef RefId="0" /></Obj>'
        '<Ref RefId="1" N="b" />'
        '<Ref RefId="0" N="self" />'
        "</MS></Obj>"
    )
    actual = read_clixml(xml)

    assert isinstance(actual, ClixmlObject)
    a = actual.extended["a"]
    assert isinstance(a, ClixmlObject)
    assert a.type_names == ["Foo", "System.Object"]
    # A TNRef is a copy, changing one does not change the other.
    assert a.type_names is not actual.type_names
    assert actual.extended["b"] is a
    assert actual.extended["self"] is actual


def test_read_unknown_ref() -> None:
    with pytest.raises(SerializationError):
        read_clixml('<Obj RefId="0"><MS><Ref N="a" RefId="1" /></MS></Obj>')


def test_write_refs() -> None:
    child = ClixmlObject(type_names=["Foo", "System.Object"])
    other = ClixmlObject(type_names=["Foo", "System.Object"])
    root = ClixmlObject(type_names=["Bar", "System.Object"])
    root.extended = {"a": child, "b": child, "c": other, "self": root}

    assert write_clixml(root) == (
        '<Obj RefId="0"><TN RefId="0"><T>Bar</T><T>System.Object</T></TN><MS>'
        '<Obj RefId="1" N="a"><TN RefId="1"><T>Foo</T><T>System.Object</T></TN></Obj>'
        '<Ref RefId="1" N="b" />'
        # Type names are referenced by the whole list, not the instance.
        '<Obj RefId="2" N="c"><TNRef RefId="1" /></Obj>'
        '<Ref RefId="0" N="self" />'
        "</MS></Obj>"
    )


def test_write_same_primitive_not_ref() -> None:
    value = ClixmlPrimitive("S", "a")
    root = ClixmlObject(adapted={"a": value, "b": value})
    assert write_clixml(root) == '<Obj RefId="0"><Props><S N="a">a</S><S N="b">a</S></Props></Obj>'


def test_write_element_order() -> None:
    root = ClixmlObject(
        type_names=["Foo"],
        to_string="str",
        base=ClixmlPrimitive("I32", 1),
        adapted={"a": ClixmlPrimitive("I32", 2)},
        extended={"e": ClixmlPrimitive("I32", 3)},
    )
    assert write_clixml(root) == (
        '<Obj RefId="0"><TN RefId="0"><T>Foo</T></TN><ToString>str</ToString>'
        '<I32>1</I32><MS><I32 N="e">3</I32></MS><Props><I32 N="a">2</I32></Props></Obj>'
    )


def test_read_namespaced_document() -> None:
    xml = '<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">%s</Objs>' % (
        PS_NESTED_MEMBER_SET
    )
    obj = ET.fromstring(xml)[0]
    actual = read_clixml(obj)
    assert isinstance(actual, ClixmlObject)
    assert actual.extended["Plain"] == ClixmlPrimitive("S", "x")


@pytest.mark.parametrize("xml", ["<LST />", "<DCT />", '<MS N="a" />'])
def test_read_container_top_level(xml: str) -> None:
    with pytest.raises(SerializationError, match="only valid inside an object"):
        read_clixml(xml)


def test_read_unknown_element() -> None:
    with pytest.raises(SerializationError):
        read_clixml("<Unknown />")
