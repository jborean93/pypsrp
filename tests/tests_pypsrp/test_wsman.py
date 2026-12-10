from __future__ import annotations

import http.server
import importlib
import os
import threading
import typing as t
import uuid
import xml.etree.ElementTree as ET

import pytest
import requests
import requests.adapters
from pytest_mock import MockerFixture
from requests.auth import HTTPBasicAuth

from pypsrp.encryption import WinRMEncryption
from pypsrp.exceptions import (
    AuthenticationError,
    WinRMError,
    WinRMTransportError,
    WSManFaultError,
)
from pypsrp.negotiate import HTTPNegotiateAuth
from pypsrp.wsman import (
    NAMESPACES,
    OptionSet,
    SelectorSet,
    WSMan,
    WSManAction,
    _TransportHTTP,
)

_INTERNAL_ERROR_FAULT = (
    '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
    + 'xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault"><s:Body><s:Fault>'
    + "<s:Code><s:Value>s:Receiver</s:Value></s:Code>"
    + '<s:Reason><s:Text xml:lang="">Internal error</s:Text></s:Reason>'
    + '<s:Detail><f:WSManFault Code="1359" Machine="host"><f:Message>Internal error</f:Message>'
    + "</f:WSManFault></s:Detail></s:Fault></s:Body></s:Envelope>"
)


def _no_sleep(seconds: float) -> None:
    del seconds


def _has_credssp() -> bool:
    try:
        importlib.import_module("requests_credssp")
    except ImportError:
        return False
    return True


HAS_CREDSSP = _has_credssp()


class _TransportTest:
    def __init__(self, expected_action: str | None = None) -> None:
        self.endpoint = "testendpoint"
        self.expected_action = expected_action

    def send(self, xml: bytes, *_args: t.Any, **_kwargs: t.Any) -> str:
        # ensure wsman is always sending a byte string
        assert isinstance(xml, bytes)

        if self.expected_action is None:
            # see what happens if the text is XML but not a WSManFault message
            raise WinRMTransportError("http", 401, "not an XML response")

        req = ET.fromstring(xml)
        action_elem = req.find("s:Header/wsa:Action", NAMESPACES)
        assert action_elem is not None
        action = action_elem.text
        if action == self.expected_action:
            return """<s:Envelope xml:lang="en-US" xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">
                <s:Header>
                    <wsa:RelatesTo>uuid:00000000-0000-0000-0000-000000000000</wsa:RelatesTo>
                </s:Header>
                <s:Body>body</s:Body>
            </s:Envelope>"""
        else:
            # we want to set a non XML message as the response text to verify
            # the parsing failure is checked and the original exception is
            # raised
            error_msg = """<s:Envelope xml:lang="en-US" xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer" xmlns:e="http://schemas.xmlsoap.org/ws/2004/08/eventing" xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/08/addressing/fault</a:Action><a:MessageID>uuid:4DB571F9-F8DE-48FD-872C-2AF08D996249</a:MessageID><a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To><a:RelatesTo>uuid:eaa98952-3188-458f-b265-b03ace115f20</a:RelatesTo><s:NotUnderstood qname="wsman:ResourceUri" xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" />
                </s:Header>
                <s:Body>
                    <s:Fault>
                        <s:Code>
                            <s:Value>IllegalAction</s:Value>
                        </s:Code>
                        <s:Reason>
                            <s:Text xml:lang="">Illegal action '%s', expecting '%s'</s:Text>
                        </s:Reason>
                    </s:Fault>
                </s:Body>
            </s:Envelope>""" % (
                action,
                self.expected_action,
            )
            raise WinRMTransportError("http", 500, error_msg)


class TestWSMan:
    def test_wsman_defaults(self) -> None:
        actual = WSMan("")
        assert actual.max_envelope_size == 153600
        assert actual.max_payload_size < actual.max_envelope_size
        assert actual.operation_timeout == 20
        assert isinstance(actual.session_id, str)

        # verify we get a unique session id each time this is initialised
        new_wsman = WSMan("")
        assert actual.session_id != new_wsman.session_id

    def test_override_default(self) -> None:
        actual = WSMan("", 8192, 30)
        assert actual.max_envelope_size == 8192
        assert actual.max_payload_size < actual.max_envelope_size
        assert actual.operation_timeout == 30

    @pytest.mark.parametrize("max_envelope_size", [153600, 512000])
    def test_payload_size_with_encryption(self, max_envelope_size: int) -> None:
        tls = WSMan("", max_envelope_size, ssl=True, auth="ntlm")
        ntlm = WSMan("", max_envelope_size, ssl=False, auth="ntlm")
        credssp = WSMan("", max_envelope_size, ssl=False, auth="credssp")
        credssp_tls = WSMan("", max_envelope_size, ssl=True, auth="credssp")

        assert credssp.max_payload_size < ntlm.max_payload_size < tls.max_payload_size
        assert credssp_tls.max_payload_size == tls.max_payload_size

        # The base64 encoded payload plus the encryption overhead must fit in
        # the envelope size.
        for wsman, protocol in [(ntlm, WinRMEncryption.KERBEROS), (credssp, WinRMEncryption.CREDSSP)]:
            b64_size = -(-wsman.max_payload_size // 3) * 4
            overhead = WinRMEncryption.max_overhead(protocol, max_envelope_size)
            assert b64_size + overhead < max_envelope_size

    def test_invoke_command(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def mockuuid() -> uuid.UUID:
            return uuid.UUID("00000000-0000-0000-0000-000000000000")

        monkeypatch.setattr(uuid, "uuid4", mockuuid)

        wsman = WSMan("")
        monkeypatch.setattr(wsman, "transport", _TransportTest(WSManAction.COMMAND))
        actual = wsman.command("", None)  # pyright: ignore[reportArgumentType]
        assert actual.tag == "{http://www.w3.org/2003/05/soap-envelope}Body"
        assert actual.text == "body"

    def test_invoke_connect(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def mockuuid() -> uuid.UUID:
            return uuid.UUID("00000000-0000-0000-0000-000000000000")

        monkeypatch.setattr(uuid, "uuid4", mockuuid)

        wsman = WSMan("")
        monkeypatch.setattr(wsman, "transport", _TransportTest(WSManAction.CONNECT))
        actual = wsman.connect("", None)  # pyright: ignore[reportArgumentType]
        assert actual.tag == "{http://www.w3.org/2003/05/soap-envelope}Body"
        assert actual.text == "body"

    def test_invoke_create(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def mockuuid() -> uuid.UUID:
            return uuid.UUID("00000000-0000-0000-0000-000000000000")

        monkeypatch.setattr(uuid, "uuid4", mockuuid)

        wsman = WSMan("")
        monkeypatch.setattr(wsman, "transport", _TransportTest(WSManAction.CREATE))
        actual = wsman.create("", None)  # pyright: ignore[reportArgumentType]
        assert actual.tag == "{http://www.w3.org/2003/05/soap-envelope}Body"
        assert actual.text == "body"

    def test_invoke_disconnect(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def mockuuid() -> uuid.UUID:
            return uuid.UUID("00000000-0000-0000-0000-000000000000")

        monkeypatch.setattr(uuid, "uuid4", mockuuid)

        wsman = WSMan("")
        monkeypatch.setattr(wsman, "transport", _TransportTest(WSManAction.DISCONNECT))
        actual = wsman.disconnect("", None)  # pyright: ignore[reportArgumentType]
        assert actual.tag == "{http://www.w3.org/2003/05/soap-envelope}Body"
        assert actual.text == "body"

    def test_invoke_enumerate(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def mockuuid() -> uuid.UUID:
            return uuid.UUID("00000000-0000-0000-0000-000000000000")

        monkeypatch.setattr(uuid, "uuid4", mockuuid)

        wsman = WSMan("")
        monkeypatch.setattr(wsman, "transport", _TransportTest(WSManAction.ENUMERATE))
        actual = wsman.enumerate("", None)
        assert actual.tag == "{http://www.w3.org/2003/05/soap-envelope}Body"
        assert actual.text == "body"

    def test_invoke_delete(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def mockuuid() -> uuid.UUID:
            return uuid.UUID("00000000-0000-0000-0000-000000000000")

        monkeypatch.setattr(uuid, "uuid4", mockuuid)

        wsman = WSMan("")
        monkeypatch.setattr(wsman, "transport", _TransportTest(WSManAction.DELETE))
        actual = wsman.delete("", None)
        assert actual.tag == "{http://www.w3.org/2003/05/soap-envelope}Body"
        assert actual.text == "body"

    def test_invoke_get(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def mockuuid() -> uuid.UUID:
            return uuid.UUID("00000000-0000-0000-0000-000000000000")

        monkeypatch.setattr(uuid, "uuid4", mockuuid)

        wsman = WSMan("")
        monkeypatch.setattr(wsman, "transport", _TransportTest(WSManAction.GET))
        actual = wsman.get("", None)
        assert actual.tag == "{http://www.w3.org/2003/05/soap-envelope}Body"
        assert actual.text == "body"

    def test_invoke_pull(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def mockuuid() -> uuid.UUID:
            return uuid.UUID("00000000-0000-0000-0000-000000000000")

        monkeypatch.setattr(uuid, "uuid4", mockuuid)

        wsman = WSMan("")
        monkeypatch.setattr(wsman, "transport", _TransportTest(WSManAction.PULL))
        actual = wsman.pull("", None)
        assert actual.tag == "{http://www.w3.org/2003/05/soap-envelope}Body"
        assert actual.text == "body"

    def test_invoke_put(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def mockuuid() -> uuid.UUID:
            return uuid.UUID("00000000-0000-0000-0000-000000000000")

        monkeypatch.setattr(uuid, "uuid4", mockuuid)

        wsman = WSMan("")
        monkeypatch.setattr(wsman, "transport", _TransportTest(WSManAction.PUT))
        actual = wsman.put("", None)
        assert actual.tag == "{http://www.w3.org/2003/05/soap-envelope}Body"
        assert actual.text == "body"

    def test_invoke_receive(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def mockuuid() -> uuid.UUID:
            return uuid.UUID("00000000-0000-0000-0000-000000000000")

        monkeypatch.setattr(uuid, "uuid4", mockuuid)

        wsman = WSMan("")
        monkeypatch.setattr(wsman, "transport", _TransportTest(WSManAction.RECEIVE))
        actual = wsman.receive("", None)  # pyright: ignore[reportArgumentType]
        assert actual.tag == "{http://www.w3.org/2003/05/soap-envelope}Body"
        assert actual.text == "body"

    def test_invoke_reconnect(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def mockuuid() -> uuid.UUID:
            return uuid.UUID("00000000-0000-0000-0000-000000000000")

        monkeypatch.setattr(uuid, "uuid4", mockuuid)

        wsman = WSMan("")
        monkeypatch.setattr(wsman, "transport", _TransportTest(WSManAction.RECONNECT))
        actual = wsman.reconnect("", None)
        assert actual.tag == "{http://www.w3.org/2003/05/soap-envelope}Body"
        assert actual.text == "body"

    def test_invoke_send(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def mockuuid() -> uuid.UUID:
            return uuid.UUID("00000000-0000-0000-0000-000000000000")

        monkeypatch.setattr(uuid, "uuid4", mockuuid)

        wsman = WSMan("")
        monkeypatch.setattr(wsman, "transport", _TransportTest(WSManAction.SEND))
        actual = wsman.send("", None)  # pyright: ignore[reportArgumentType]
        assert actual.tag == "{http://www.w3.org/2003/05/soap-envelope}Body"
        assert actual.text == "body"

    def test_invoke_signal(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def mockuuid() -> uuid.UUID:
            return uuid.UUID("00000000-0000-0000-0000-000000000000")

        monkeypatch.setattr(uuid, "uuid4", mockuuid)

        wsman = WSMan("")
        monkeypatch.setattr(wsman, "transport", _TransportTest(WSManAction.SIGNAL))
        actual = wsman.signal("", None)  # pyright: ignore[reportArgumentType]
        assert actual.tag == "{http://www.w3.org/2003/05/soap-envelope}Body"
        assert actual.text == "body"

    def test_get_header_no_locale(self) -> None:
        wsman = WSMan("")
        _, actual = wsman._create_header("action", "resource", None, None, None)
        actual_data_locale = actual.find("wsmv:DataLocale", NAMESPACES)
        actual_locale = actual.find("wsman:Locale", NAMESPACES)
        assert actual_data_locale is not None
        assert actual_locale is not None

        xml = NAMESPACES["xml"]
        assert actual_data_locale.attrib["{%s}lang" % xml] == "en-US"
        assert actual_locale.attrib["{%s}lang" % xml] == "en-US"

    def test_get_header_explicit_locale(self) -> None:
        wsman = WSMan("", locale="en-GB")
        _, actual = wsman._create_header("action", "resource", None, None, None)
        actual_data_locale = actual.find("wsmv:DataLocale", NAMESPACES)
        actual_locale = actual.find("wsman:Locale", NAMESPACES)
        assert actual_data_locale is not None
        assert actual_locale is not None

        xml = NAMESPACES["xml"]
        assert actual_data_locale.attrib["{%s}lang" % xml] == "en-GB"
        assert actual_locale.attrib["{%s}lang" % xml] == "en-GB"

    def test_get_header_explicit_data_locale(self) -> None:
        wsman = WSMan("", data_locale="en-GB")
        _, actual = wsman._create_header("action", "resource", None, None, None)
        actual_data_locale = actual.find("wsmv:DataLocale", NAMESPACES)
        actual_locale = actual.find("wsman:Locale", NAMESPACES)
        assert actual_data_locale is not None
        assert actual_locale is not None

        xml = NAMESPACES["xml"]
        assert actual_data_locale.attrib["{%s}lang" % xml] == "en-GB"
        assert actual_locale.attrib["{%s}lang" % xml] == "en-US"

    def test_get_header_explicit_both_locale(self) -> None:
        wsman = WSMan("", locale="en-AU", data_locale="en-GB")
        _, actual = wsman._create_header("action", "resource", None, None, None)
        actual_data_locale = actual.find("wsmv:DataLocale", NAMESPACES)
        actual_locale = actual.find("wsman:Locale", NAMESPACES)
        assert actual_data_locale is not None
        assert actual_locale is not None

        xml = NAMESPACES["xml"]
        assert actual_data_locale.attrib["{%s}lang" % xml] == "en-GB"
        assert actual_locale.attrib["{%s}lang" % xml] == "en-AU"

    def test_invoke_mismatch_id(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def mockuuid() -> uuid.UUID:
            return uuid.UUID("00000000-0000-0000-0000-000000000001")

        monkeypatch.setattr(uuid, "uuid4", mockuuid)

        wsman = WSMan("")
        monkeypatch.setattr(wsman, "transport", _TransportTest(WSManAction.SEND))
        with pytest.raises(WinRMError) as exc:
            wsman.send("", None)  # pyright: ignore[reportArgumentType]
        assert (
            str(exc.value)
            == "Received related id does not match related expected message "
            + "id: Sent: uuid:00000000-0000-0000-0000-000000000001, Received: "
            + "uuid:00000000-0000-0000-0000-000000000000"
        )

    def test_invoke_transport_error(self, monkeypatch: pytest.MonkeyPatch) -> None:
        wsman = WSMan("")
        monkeypatch.setattr(wsman, "transport", _TransportTest())
        with pytest.raises(WinRMTransportError) as exc:
            wsman.send("", None)  # pyright: ignore[reportArgumentType]
        error_msg = "Bad HTTP response returned from the server. Code: 401, Content: 'not an XML response'"
        assert str(exc.value) == error_msg
        assert exc.value.code == 401
        assert exc.value.protocol == "http"
        assert exc.value.message == error_msg
        assert exc.value.response_text == "not an XML response"

    def test_invoke_wsman_fault(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # we set Create and send Send to cause the test transport to fire the
        # error we want
        wsman = WSMan("")
        monkeypatch.setattr(wsman, "transport", _TransportTest(WSManAction.CREATE))
        with pytest.raises(WSManFaultError) as exc:
            wsman.send("", None)  # pyright: ignore[reportArgumentType]
        error_msg = (
            "Received a WSManFault message. (Code: IllegalAction, Reason: " + "Illegal action '%s', expecting '%s')"
        ) % (WSManAction.SEND, WSManAction.CREATE)
        assert str(exc.value) == error_msg
        assert exc.value.code == "IllegalAction"
        assert exc.value.machine is None
        assert exc.value.message == error_msg
        assert exc.value.provider is None
        assert exc.value.provider_fault is None
        assert exc.value.reason == "Illegal action '%s', expecting '%s'" % (WSManAction.SEND, WSManAction.CREATE)

    def test_raise_native_wsman_fault(self) -> None:
        xml_text = """
        <s:Envelope xml:lang="en-US" xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer" xmlns:e="http://schemas.xmlsoap.org/ws/2004/08/eventing" xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/08/addressing/fault</a:Action><a:MessageID>uuid:4DB571F9-F8DE-48FD-872C-2AF08D996249</a:MessageID><a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To><a:RelatesTo>uuid:eaa98952-3188-458f-b265-b03ace115f20</a:RelatesTo><s:NotUnderstood qname="wsman:ResourceUri" xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" />
            </s:Header>
            <s:Body>
                <s:Fault>
                    <s:Code>
                        <s:Value>s:MustUnderstand</s:Value>
                    </s:Code>
                    <s:Reason>
                        <s:Text xml:lang="">The WS-Management service cannot process a SOAP header in the request that is marked as mustUnderstand by the client.  This could be caused by the use of a version of the protocol which is not supported, or may be an incompatibility  between the client and server implementations. </s:Text>
                    </s:Reason>
                </s:Fault>
            </s:Body>
        </s:Envelope>"""
        with pytest.raises(WSManFaultError) as exc:
            raise WSMan._parse_wsman_fault(xml_text)
        assert exc.value.code == "s:MustUnderstand"
        assert exc.value.machine is None
        assert (
            exc.value.message
            == "Received a WSManFault message. (Code: s:MustUnderstand, "
            + "Reason: The WS-Management service cannot process a SOAP header "
            + "in the request that is marked as mustUnderstand by the client. "
            + " This could be caused by the use of a version of the protocol "
            + "which is not supported, or may be an incompatibility  between "
            + "the client and server implementations.)"
        )
        assert exc.value.provider is None
        assert exc.value.provider_fault is None
        assert exc.value.provider_path is None
        assert (
            exc.value.reason
            == "The WS-Management service cannot process a SOAP header in the "
            + "request that is marked as mustUnderstand by the client.  This "
            + "could be caused by the use of a version of the protocol which "
            + "is not supported, or may be an incompatibility  between the "
            + "client and server implementations."
        )

    def test_raise_native_wsman_fault_no_reason(self) -> None:
        xml_text = """
        <s:Envelope xml:lang="en-US" xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer" xmlns:e="http://schemas.xmlsoap.org/ws/2004/08/eventing" xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd"><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2004/08/addressing/fault</a:Action><a:MessageID>uuid:4DB571F9-F8DE-48FD-872C-2AF08D996249</a:MessageID><a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To><a:RelatesTo>uuid:eaa98952-3188-458f-b265-b03ace115f20</a:RelatesTo><s:NotUnderstood qname="wsman:ResourceUri" xmlns:wsman="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" />
            </s:Header>
            <s:Body>
                <s:Fault>
                    <s:Code>
                        <s:Value>s:Unknown</s:Value>
                    </s:Code>
                </s:Fault>
            </s:Body>
        </s:Envelope>"""
        with pytest.raises(WSManFaultError) as exc:
            raise WSMan._parse_wsman_fault(xml_text)
        assert exc.value.code == "s:Unknown"
        assert exc.value.machine is None
        assert exc.value.message == "Received a WSManFault message. (Code: s:Unknown)"
        assert exc.value.provider is None
        assert exc.value.provider_fault is None
        assert exc.value.provider_path is None
        assert exc.value.reason is None

    def test_raise_wsman_fault_with_wsman_fault(self) -> None:
        xml_text = r"""
        <s:Envelope xml:lang="en-US" xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer" xmlns:e="http://schemas.xmlsoap.org/ws/2004/08/eventing" xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd">
            <s:Header>
                <a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/fault</a:Action>
                <a:MessageID>uuid:348D9DCE-B99B-4EBD-A90B-624854B032BB</a:MessageID>
                <a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To>
                <a:RelatesTo>uuid:a82b5f24-7a6c-4170-8cd1-d2031b1203fd</a:RelatesTo>
            </s:Header>
            <s:Body>
                <s:Fault>
                    <s:Code>
                        <s:Value>s:Sender</s:Value>
                        <s:Subcode>
                            <s:Value>w:InvalidParameter</s:Value>
                        </s:Subcode>
                    </s:Code>
                    <s:Reason>
                        <s:Text xml:lang="">The parameter is incorrect. </s:Text>
                    </s:Reason>
                    <s:Detail>
                        <w:FaultDetail>http://schemas.dmtf.org/wbem/wsman/1/wsman/faultDetail/InvalidValue</w:FaultDetail>
                        <f:WSManFault xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault" Code="87" Machine="SERVER2016.domain.local">
                            <f:Message><f:ProviderFault provider="Shell cmd plugin" path="%systemroot%\system32\winrscmd.dll">The parameter is incorrect. </f:ProviderFault></f:Message>
                        </f:WSManFault>
                    </s:Detail>
                </s:Fault>
            </s:Body>
        </s:Envelope>"""
        with pytest.raises(WSManFaultError) as exc:
            raise WSMan._parse_wsman_fault(xml_text)
        assert exc.value.code == 87
        assert exc.value.machine == "SERVER2016.domain.local"
        assert (
            exc.value.message
            == "Received a WSManFault message. (Code: 87, Machine: "
            + "SERVER2016.domain.local, Reason: The parameter is incorrect., "
            + "Provider: Shell cmd plugin, Provider Path: %systemroot%\\"
            + "system32\\winrscmd.dll, Provider Fault: The parameter is "
            + "incorrect.)"
        )
        assert exc.value.provider == "Shell cmd plugin"
        assert exc.value.provider_fault == "The parameter is incorrect."
        assert exc.value.provider_path == "%systemroot%\\system32\\winrscmd.dll"
        assert exc.value.reason == "The parameter is incorrect."

    def test_raise_wsman_fault_without_provider(self) -> None:
        xml_text = r"""
        <s:Envelope xml:lang="en-US" xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer" xmlns:e="http://schemas.xmlsoap.org/ws/2004/08/eventing" xmlns:n="http://schemas.xmlsoap.org/ws/2004/09/enumeration" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd">
            <s:Header>
                <a:Action>http://schemas.dmtf.org/wbem/wsman/1/wsman/fault</a:Action>
                <a:MessageID>uuid:EE71C444-1658-4B3F-916D-54CE43B68BC9</a:MessageID>
                <a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To>
                <a:RelatesTo>uuid.761ca906-0bf0-41bb-a9d9-4cbbca986aeb</a:RelatesTo>
            </s:Header>
            <s:Body>
                <s:Fault>
                    <s:Code>
                        <s:Value>s:Sender</s:Value>
                        <s:Subcode>
                            <s:Value>w:SchemaValidationError</s:Value>
                        </s:Subcode>
                    </s:Code>
                    <s:Reason>
                        <s:Text xml:lang="">The SOAP XML in the message does not match the corresponding XML schema definition. Change the XML and retry. </s:Text>
                    </s:Reason>
                    <s:Detail>
                        <f:WSManFault xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault" Code="2150858817" Machine="SERVER2008.domain.local">
                            <f:Message>The Windows Remote Shell cannot process the request. The SOAP packet contains an element Argument that is invalid. Retry the request with the correct XML element. </f:Message>
                        </f:WSManFault>
                    </s:Detail>
                </s:Fault>
            </s:Body>
        </s:Envelope>"""
        with pytest.raises(WSManFaultError) as exc:
            raise WSMan._parse_wsman_fault(xml_text)
        assert exc.value.code == 2150858817
        assert exc.value.machine == "SERVER2008.domain.local"
        assert (
            exc.value.message
            == "Received a WSManFault message. (Code: 2150858817, Machine: "
            + "SERVER2008.domain.local, Reason: The Windows Remote Shell "
            + "cannot process the request. The SOAP packet contains an "
            + "element Argument that is invalid. Retry the request with the "
            + "correct XML element.)"
        )
        assert exc.value.provider is None
        assert exc.value.provider_fault is None
        assert exc.value.provider_path is None
        assert (
            exc.value.reason
            == "The Windows Remote Shell cannot process the request. The SOAP "
            + "packet contains an element Argument that is invalid. Retry the "
            + "request with the correct XML element."
        )

    @pytest.mark.parametrize(
        "code, failures, expected_calls, success",
        [
            (0x3FA, 1, 2, True),
            (0x800703FA, 2, 3, True),
            (0x3FA, 3, 3, False),
            (5, 1, 1, False),
        ],
    )
    def test_wsman_create_retry(
        self, code: int, failures: int, expected_calls: int, success: bool, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sleeps: list[float] = []
        monkeypatch.setattr("pypsrp.wsman.time.sleep", sleeps.append)
        wsman = WSMan("")
        actions: list[str] = []
        response = ET.fromstring('<s:Envelope xmlns:s="%s"><s:Body /></s:Envelope>' % NAMESPACES["s"])

        def invoke(action: str, *args: t.Any, **kwargs: t.Any) -> ET.Element:
            del args, kwargs
            actions.append(action)
            if len(actions) <= failures:
                raise WSManFaultError(code, "host", "reason", None, None, None)
            return response

        monkeypatch.setattr(wsman, "invoke", invoke)
        resource = ET.Element("shell")

        if success:
            wsman.create("uri", resource)
        else:
            with pytest.raises(WSManFaultError):
                wsman.create("uri", resource)

        assert actions == [WSManAction.CREATE] * expected_calls
        assert sleeps == [0.5] * (expected_calls - 1)

    def test_wsman_update_envelope_size_explicit(self) -> None:
        wsman = WSMan("")
        wsman.update_max_payload_size(4096)
        assert wsman.max_envelope_size == 4096
        # this next value is dependent on a lot of things such as python
        # version and rounding differences, we will just assert against a range
        assert 1450 <= wsman.max_payload_size <= 1835

    @pytest.mark.parametrize(
        "wsman_conn",
        # we just want to validate against different env
        # set on a server
        [[False, "test_wsman_update_envelope_size_150"]],
        indirect=True,
    )
    def test_wsman_update_envelope_size_150(self, wsman_conn: WSMan) -> None:
        wsman_conn.update_max_payload_size()
        assert wsman_conn.max_envelope_size == 153600
        # this next value is dependent on a lot of things such as python
        # version and rounding differences, we will just assert against a range
        assert 113574 <= wsman_conn.max_payload_size <= 113952

    @pytest.mark.parametrize(
        "wsman_conn",
        # we just want to validate against different env
        # set on a server
        [[False, "test_wsman_update_envelope_size_500"]],
        indirect=True,
    )
    def test_wsman_update_envelope_size_500(self, wsman_conn: WSMan) -> None:
        wsman_conn.update_max_payload_size()
        assert wsman_conn.max_envelope_size == 512000
        # this next value is dependent on a lot of things such as python
        # version and rounding differences, we will just assert against a range
        assert 382374 <= wsman_conn.max_payload_size <= 382752

    @pytest.mark.parametrize(
        "wsman_conn",
        # we just want to validate against different env
        # set on a server
        [[False, "test_wsman_update_envelope_size_4096"]],
        indirect=True,
    )
    def test_wsman_update_envelope_size_4096(self, wsman_conn: WSMan) -> None:
        wsman_conn.update_max_payload_size()
        assert wsman_conn.max_envelope_size == 4194304
        # this next value is dependent on a lot of things such as python
        # version and rounding differences, we will just assert against a range
        assert 3144102 <= wsman_conn.max_payload_size <= 3144480


class TestOptionSet:
    def test_set_no_options(self) -> None:
        option_set = OptionSet()
        actual = option_set.pack()
        assert len(actual.attrib.keys()) == 1
        assert actual.attrib["{http://www.w3.org/2003/05/soap-envelope}mustUnderstand"] == "true"
        assert actual.tag == "{http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd}OptionSet"
        assert actual.text is None
        assert list(actual) == []
        assert str(option_set) == "{}"

    def test_set_one_option(self) -> None:
        option_set = OptionSet()
        option_set.add_option("key", "value")
        actual = option_set.pack()
        assert len(actual.attrib.keys()) == 1
        assert actual.attrib["{http://www.w3.org/2003/05/soap-envelope}mustUnderstand"] == "true"
        assert actual.tag == "{http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd}OptionSet"
        assert actual.text is None
        children = list(actual)
        assert len(children) == 1
        assert len(children[0].attrib.keys()) == 1
        assert children[0].attrib["Name"] == "key"
        assert children[0].tag == "{http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd}Option"
        assert children[0].text == "value"
        assert str(option_set) == "{'key': 'value'}"

    def test_set_one_option_with_attributes(self) -> None:
        option_set = OptionSet()
        option_set.add_option("key", "value", {"attrib1": "value1", "attrib2": "value2"})
        actual = option_set.pack()
        assert len(actual.attrib.keys()) == 1
        assert actual.attrib["{http://www.w3.org/2003/05/soap-envelope}mustUnderstand"] == "true"
        assert actual.tag == "{http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd}OptionSet"
        assert actual.text is None
        children = list(actual)
        assert len(children) == 1
        assert len(children[0].attrib.keys()) == 3
        assert children[0].attrib["Name"] == "key"
        assert children[0].attrib["attrib1"] == "value1"
        assert children[0].attrib["attrib2"] == "value2"
        assert children[0].tag == "{http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd}Option"
        assert children[0].text == "value"
        assert str(option_set) == "{'key': 'value'}"

    def test_set_multiple_options(self) -> None:
        option_set = OptionSet()
        option_set.add_option("key1", "value1")
        option_set.add_option("key2", "value2")
        actual = option_set.pack()
        assert len(actual.attrib.keys()) == 1
        assert actual.attrib["{http://www.w3.org/2003/05/soap-envelope}mustUnderstand"] == "true"
        assert actual.tag == "{http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd}OptionSet"
        assert actual.text is None
        children = list(actual)
        assert len(children) == 2

        assert len(children[0].attrib.keys()) == 1
        assert children[0].attrib["Name"] == "key1"
        assert children[0].tag == "{http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd}Option"
        assert children[0].text == "value1"

        assert len(children[1].attrib.keys()) == 1
        assert children[1].attrib["Name"] == "key2"
        assert children[1].tag == "{http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd}Option"
        assert children[1].text == "value2"

        assert str(option_set) == "{'key1': 'value1', 'key2': 'value2'}"


class TestSelectorSet:
    def test_set_no_options(self) -> None:
        selector_set = SelectorSet()
        actual = selector_set.pack()
        assert len(actual.attrib.keys()) == 0
        assert actual.tag == "{http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd}SelectorSet"
        assert actual.text is None
        assert list(actual) == []
        assert str(selector_set) == "{}"

    def test_set_one_option(self) -> None:
        selector_set = SelectorSet()
        selector_set.add_option("key", "value")
        actual = selector_set.pack()
        assert len(actual.attrib.keys()) == 0
        assert actual.tag == "{http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd}SelectorSet"
        assert actual.text is None
        children = list(actual)
        assert len(children) == 1
        assert len(children[0].attrib.keys()) == 1
        assert children[0].attrib["Name"] == "key"
        assert children[0].tag == "{http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd}Selector"
        assert children[0].text == "value"
        assert str(selector_set) == "{'key': 'value'}"

    def test_set_one_option_with_attributes(self) -> None:
        selector_set = SelectorSet()
        selector_set.add_option("key", "value", {"attrib1": "value1", "attrib2": "value2"})
        actual = selector_set.pack()
        assert len(actual.attrib.keys()) == 0
        assert actual.tag == "{http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd}SelectorSet"
        assert actual.text is None
        children = list(actual)
        assert len(children) == 1
        assert len(children[0].attrib.keys()) == 3
        assert children[0].attrib["Name"] == "key"
        assert children[0].attrib["attrib1"] == "value1"
        assert children[0].attrib["attrib2"] == "value2"
        assert children[0].tag == "{http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd}Selector"
        assert children[0].text == "value"
        assert str(selector_set) == "{'key': 'value'}"

    def test_set_multiple_options(self) -> None:
        selector_set = SelectorSet()
        selector_set.add_option("key1", "value1")
        selector_set.add_option("key2", "value2")
        actual = selector_set.pack()
        assert len(actual.attrib.keys()) == 0
        assert actual.tag == "{http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd}SelectorSet"
        assert actual.text is None
        children = list(actual)
        assert len(children) == 2

        assert len(children[0].attrib.keys()) == 1
        assert children[0].attrib["Name"] == "key1"
        assert children[0].tag == "{http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd}Selector"
        assert children[0].text == "value1"

        assert len(children[1].attrib.keys()) == 1
        assert children[1].attrib["Name"] == "key2"
        assert children[1].tag == "{http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd}Selector"
        assert children[1].text == "value2"

        assert str(selector_set) == "{'key1': 'value1', 'key2': 'value2'}"


class TestTransportHTTP:
    def test_not_supported_auth(self) -> None:
        with pytest.raises(ValueError) as err:
            _TransportHTTP("", "", auth="fake")  # pyright: ignore[reportArgumentType]
        assert (
            str(err.value)
            == "The specified auth 'fake' is not supported, please select one "
            + "of 'basic, certificate, credssp, kerberos, negotiate, ntlm'"
        )

    def test_invalid_encryption_value(self) -> None:
        with pytest.raises(ValueError) as err:
            _TransportHTTP("", "", encryption="fake")  # pyright: ignore[reportArgumentType]
        assert str(err.value) == "The encryption value 'fake' must be auto, always, or never"

    def test_encryption_always_not_valid_auth_ssl(self) -> None:
        with pytest.raises(ValueError) as err:
            _TransportHTTP("", "", auth="basic", encryption="always", ssl=True)  # pyright: ignore[reportArgumentType]
        assert (
            str(err.value)
            == "Cannot use message encryption with auth 'basic', either set "
            + "encryption='auto' or use one of the following auth providers: "
            + "credssp, kerberos, negotiate, ntlm"
        )

    def test_encryption_auto_not_valid_auth_no_ssl(self) -> None:
        with pytest.raises(ValueError) as err:
            _TransportHTTP("", "", auth="basic", encryption="auto", ssl=False)  # pyright: ignore[reportArgumentType]
        assert (
            str(err.value)
            == "Cannot use message encryption with auth 'basic', either set "
            + "encryption='never', use ssl=True or use one of the following "
            + "auth providers: credssp, kerberos, negotiate, ntlm"
        )

    def test_build_basic_no_username(self) -> None:
        transport = _TransportHTTP("")
        with pytest.raises(ValueError) as err:
            transport._build_auth_basic(None)  # pyright: ignore[reportArgumentType]
        assert str(err.value) == "For basic auth, the username must be specified"

    def test_build_basic_no_password(self) -> None:
        transport = _TransportHTTP("", username="user")
        with pytest.raises(ValueError) as err:
            transport._build_auth_basic(None)  # pyright: ignore[reportArgumentType]
        assert str(err.value) == "For basic auth, the password must be specified"

    def test_build_basic(self) -> None:
        transport = _TransportHTTP("", username="user", password="pass", auth="basic")
        session = transport._build_session()
        assert transport.encryption is None
        assert isinstance(session.auth, HTTPBasicAuth)
        assert session.auth.username == "user"
        assert session.auth.password == "pass"

    def test_build_certificate_no_key_pem(self) -> None:
        transport = _TransportHTTP("")
        with pytest.raises(ValueError) as err:
            transport._build_auth_certificate(None)  # pyright: ignore[reportArgumentType]
        assert (
            str(err.value)
            == "For certificate auth, the path to the certificate key pem file "
            + "must be specified with certificate_key_pem"
        )

    def test_build_certificate_no_pem(self) -> None:
        transport = _TransportHTTP("", certificate_key_pem="path")
        with pytest.raises(ValueError) as err:
            transport._build_auth_certificate(None)  # pyright: ignore[reportArgumentType]
        assert (
            str(err.value)
            == "For certificate auth, the path to the certificate pem file " + "must be specified with certificate_pem"
        )

    def test_build_certificate_not_ssl(self) -> None:
        transport = _TransportHTTP("", certificate_key_pem="path", certificate_pem="path", ssl=False)
        with pytest.raises(ValueError) as err:
            transport._build_auth_certificate(None)  # pyright: ignore[reportArgumentType]
        assert str(err.value) == "For certificate auth, SSL must be used"

    def test_build_certificate(self) -> None:
        transport = _TransportHTTP("", auth="certificate", certificate_key_pem="key_pem", certificate_pem="pem")
        session = transport._build_session()
        assert transport.encryption is None
        assert session.auth is None
        assert session.cert == ("pem", "key_pem")
        assert session.headers["Authorization"] == "http://schemas.dmtf.org/wbem/wsman/1/wsman/secprofile/https/mutual"

    @pytest.mark.skipif(
        HAS_CREDSSP,
        reason="only raises if requests-credssp is not installed",
    )
    def test_build_credssp_not_imported(self) -> None:
        transport = _TransportHTTP("", username="user", password="password")
        with pytest.raises(
            ImportError,
            match=(
                r"Cannot use CredSSP auth as requests-credssp is not "
                r"installed: No module named '?requests_credssp'?"
            ),
        ):
            transport._build_auth_credssp(None)  # pyright: ignore[reportArgumentType]

    def test_build_credssp_no_username(self) -> None:
        transport = _TransportHTTP("")
        with pytest.raises(ValueError) as err:
            transport._build_auth_credssp(None)  # pyright: ignore[reportArgumentType]
        assert str(err.value) == "For credssp auth, the username must be specified"

    def test_build_credssp_no_password(self) -> None:
        transport = _TransportHTTP("", username="user")
        with pytest.raises(ValueError) as err:
            transport._build_auth_credssp(None)  # pyright: ignore[reportArgumentType]
        assert str(err.value) == "For credssp auth, the password must be specified"

    def test_build_credssp_no_kwargs(self) -> None:
        pytest.importorskip("requests_credssp")
        from requests_credssp import HttpCredSSPAuth

        transport = _TransportHTTP("", username="user", password="pass", auth="credssp")
        session = transport._build_session()
        assert isinstance(session.auth, HttpCredSSPAuth)
        assert session.auth.disable_tlsv1_2 is False
        assert session.auth.minimum_version == 2
        assert session.auth.password == "pass"
        assert session.auth.username == "user"

    def test_build_credssp_with_kwargs(self) -> None:
        pytest.importorskip("requests_credssp")
        from requests_credssp import HttpCredSSPAuth

        transport = _TransportHTTP(
            "",
            username="user",
            password="pass",
            auth="credssp",
            credssp_auth_mechanism="kerberos",
            credssp_disable_tlsv1_2=True,
            credssp_minimum_version=5,
        )

        session = transport._build_session()
        assert isinstance(session.auth, HttpCredSSPAuth)
        assert session.auth.disable_tlsv1_2 is True
        assert session.auth.minimum_version == 5
        assert session.auth.password == "pass"
        assert session.auth.username == "user"

    def test_build_kerberos(self) -> None:
        transport = _TransportHTTP("", auth="kerberos")
        session = transport._build_session()
        assert isinstance(session.auth, HTTPNegotiateAuth)
        assert session.auth.auth_provider == "kerberos"
        assert session.auth.delegate is False
        assert session.auth.hostname_override is None
        assert session.auth.password is None
        assert session.auth.send_cbt is True
        assert session.auth.service == "host"
        assert session.auth.username is None
        assert session.auth.wrap_required is False

    def test_build_kerberos_with_kwargs(self) -> None:
        transport = _TransportHTTP(
            "",
            auth="kerberos",
            username="user",
            ssl=False,
            password="pass",
            negotiate_delegate=True,
            negotiate_hostname_override="host1",
            negotiate_send_cbt=False,
            negotiate_service="HTTP",
        )
        session = transport._build_session()
        assert isinstance(session.auth, HTTPNegotiateAuth)
        assert session.auth.auth_provider == "kerberos"
        assert session.auth.delegate is True
        assert session.auth.hostname_override == "host1"
        assert session.auth.password == "pass"
        assert session.auth.send_cbt is False
        assert session.auth.service == "HTTP"
        assert session.auth.username == "user"
        assert session.auth.wrap_required is True

    def test_build_negotiate(self) -> None:
        transport = _TransportHTTP("")
        session = transport._build_session()
        assert isinstance(session.auth, HTTPNegotiateAuth)
        assert session.auth.auth_provider == "negotiate"
        assert session.auth.delegate is False
        assert session.auth.hostname_override is None
        assert session.auth.password is None
        assert session.auth.send_cbt is True
        assert session.auth.service == "host"
        assert session.auth.username is None
        assert session.auth.wrap_required is False

    def test_build_negotiate_with_kwargs(self) -> None:
        transport = _TransportHTTP(
            "",
            auth="negotiate",
            username="user",
            ssl=False,
            password="pass",
            negotiate_delegate=True,
            negotiate_hostname_override="host",
            negotiate_send_cbt=False,
            negotiate_service="HTTP",
        )
        session = transport._build_session()
        assert isinstance(session.auth, HTTPNegotiateAuth)
        assert session.auth.auth_provider == "negotiate"
        assert session.auth.delegate is True
        assert session.auth.hostname_override == "host"
        assert session.auth.password == "pass"
        assert session.auth.send_cbt is False
        assert session.auth.service == "HTTP"
        assert session.auth.username == "user"
        assert session.auth.wrap_required is True

    def test_build_ntlm(self) -> None:
        transport = _TransportHTTP("", auth="ntlm")
        session = transport._build_session()
        assert isinstance(session.auth, HTTPNegotiateAuth)
        assert session.auth.auth_provider == "ntlm"
        assert session.auth.delegate is False
        assert session.auth.hostname_override is None
        assert session.auth.password is None
        assert session.auth.send_cbt is True
        assert session.auth.service == "host"
        assert session.auth.username is None
        assert session.auth.wrap_required is False

    def test_build_ntlm_with_kwargs(self) -> None:
        transport = _TransportHTTP(
            "",
            auth="ntlm",
            username="user",
            ssl=False,
            password="pass",
            negotiate_delegate=True,
            negotiate_hostname_override="host1",
            negotiate_send_cbt=False,
            negotiate_service="HTTP",
            cert_validation=False,
        )
        session = transport._build_session()
        assert isinstance(session.auth, HTTPNegotiateAuth)
        assert session.auth.auth_provider == "ntlm"
        assert session.auth.delegate is True
        assert session.auth.hostname_override == "host1"
        assert session.auth.password == "pass"
        assert session.auth.send_cbt is False
        assert session.auth.service == "HTTP"
        assert session.auth.username == "user"
        assert session.auth.wrap_required is True

    def test_build_session_retries(self) -> None:
        transport = _TransportHTTP("", reconnection_retries=3, reconnection_backoff=1.5)
        session = transport._build_session()
        for scheme in ["http://", "https://"]:
            retries = t.cast(requests.adapters.HTTPAdapter, session.get_adapter(scheme)).max_retries
            assert retries.total == 3
            assert retries.connect == 3
            assert retries.read == 0
            assert retries.status == 0
            assert retries.backoff_factor == 1.5
            assert not retries.status_forcelist

    @pytest.mark.parametrize("retry_after", [False, True])
    def test_send_status_not_retried(self, retry_after: bool) -> None:
        # A sent request may have been processed so it must not be resent,
        # even for a status code that is normally retryable.
        received: list[bytes] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                received.append(self.rfile.read(int(self.headers.get("Content-Length", 0))))
                self.send_response(503)
                if retry_after:
                    self.send_header("Retry-After", "0")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, format: str, *args: t.Any) -> None:
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            transport = _TransportHTTP(
                "127.0.0.1",
                port=server.server_port,
                ssl=False,
                auth="basic",
                username="user",
                password="pass",
                encryption="never",
                reconnection_retries=3,
                reconnection_backoff=0,
            )
            with pytest.raises(WinRMTransportError) as err:
                transport.send(b"<message />")
            transport.close()
        finally:
            server.shutdown()
            server.server_close()

        assert err.value.code == 503
        assert received == [b"<message />"]

    def test_build_session_default(self) -> None:
        transport = _TransportHTTP("")
        session = transport._build_session()
        assert session.headers["User-Agent"] == "Python PSRP Client"
        assert session.trust_env is True
        assert isinstance(session.auth, HTTPNegotiateAuth)
        assert "http" not in session.proxies
        assert "https" not in session.proxies
        assert session.verify is True

    def test_build_session_cert_validate(self) -> None:
        transport = _TransportHTTP("", cert_validation=True)
        session = transport._build_session()
        assert session.verify is True

    def test_build_session_cert_validate_env(self) -> None:
        transport = _TransportHTTP("", cert_validation=True)
        os.environ["REQUESTS_CA_BUNDLE"] = "path_to_REQUESTS_CA_CERT"
        try:
            session = transport._build_session()
        finally:
            del os.environ["REQUESTS_CA_BUNDLE"]
        assert session.verify == "path_to_REQUESTS_CA_CERT"

    def test_build_session_cert_validate_path_override_env(self) -> None:
        transport = _TransportHTTP("", cert_validation="kwarg_path")
        os.environ["REQUESTS_CA_BUNDLE"] = "path_to_REQUESTS_CA_CERT"
        try:
            session = transport._build_session()
        finally:
            del os.environ["REQUESTS_CA_BUNDLE"]
        assert session.verify == "kwarg_path"

    def test_build_session_cert_no_validate(self) -> None:
        transport = _TransportHTTP("", cert_validation=False)
        session = transport._build_session()
        assert session.verify is False

    def test_build_session_cert_no_validate_override_env(self) -> None:
        transport = _TransportHTTP("", cert_validation=False)
        os.environ["REQUESTS_CA_BUNDLE"] = "path_to_REQUESTS_CA_CERT"
        try:
            session = transport._build_session()
        finally:
            del os.environ["REQUESTS_CA_BUNDLE"]
        assert session.verify is False

    def test_build_session_proxies_default(self) -> None:
        transport = _TransportHTTP("server")
        session = transport._build_session()
        assert "http" not in session.proxies
        assert "https" not in session.proxies

    def test_build_session_proxies_env(self) -> None:
        transport = _TransportHTTP("server")
        os.environ["https_proxy"] = "https://envproxy"
        try:
            session = transport._build_session()
        finally:
            del os.environ["https_proxy"]
        assert "http" not in session.proxies
        assert session.proxies["https"] == "https://envproxy"

    def test_build_session_proxies_kwarg(self) -> None:
        transport = _TransportHTTP("server", proxy="https://kwargproxy")
        session = transport._build_session()
        assert "http" not in session.proxies
        assert session.proxies["https"] == "https://kwargproxy"

    def test_build_session_proxies_kwarg_non_ssl(self) -> None:
        transport = _TransportHTTP("server", proxy="http://kwargproxy", ssl=False)
        session = transport._build_session()
        assert session.proxies["http"] == "http://kwargproxy"
        assert "https" not in session.proxies

    def test_build_session_proxies_env_kwarg_override(self) -> None:
        transport = _TransportHTTP("server", proxy="https://kwargproxy")
        os.environ["https_proxy"] = "https://envproxy"
        try:
            session = transport._build_session()
        finally:
            del os.environ["https_proxy"]
        assert "http" not in session.proxies
        assert session.proxies["https"] == "https://kwargproxy"

    def test_build_session_proxies_env_no_proxy_override(self) -> None:
        transport = _TransportHTTP("server", no_proxy=True)
        os.environ["https_proxy"] = "https://envproxy"
        try:
            session = transport._build_session()
        finally:
            del os.environ["https_proxy"]
        assert session.proxies == {"https": False}

    def test_build_session_proxies_kwarg_ignore_no_proxy(self) -> None:
        transport = _TransportHTTP("server", proxy="https://kwargproxy", no_proxy=True)
        session = transport._build_session()
        assert "http" not in session.proxies
        assert session.proxies["https"] == "https://kwargproxy"

    def test_send_without_encryption(self, monkeypatch: pytest.MonkeyPatch, mocker: MockerFixture) -> None:
        send_mock = mocker.MagicMock()

        monkeypatch.setattr(_TransportHTTP, "_send_request", send_mock)

        transport = _TransportHTTP("server")
        transport.send(b"message")

        assert send_mock.call_count == 1
        actual_request = send_mock.call_args[0][0]

        assert actual_request.body == b"message"
        assert actual_request.url == "https://server:5986/wsman"
        assert actual_request.headers["content-type"] == "application/soap+xml;charset=UTF-8"

    def test_send_with_encryption(self, monkeypatch: pytest.MonkeyPatch, mocker: MockerFixture) -> None:
        send_mock = mocker.MagicMock()

        def send_request(self: _TransportHTTP, *args: t.Any, **kwargs: t.Any) -> t.Any:
            assert self.session is not None
            auth = t.cast(HTTPNegotiateAuth, self.session.auth)
            auth.contexts["server"] = mocker.MagicMock()

            return send_mock(*args, **kwargs)

        wrap_mock = mocker.MagicMock()
        wrap_mock.return_value = "multipart/encrypted", b"wrapped"

        monkeypatch.setattr(_TransportHTTP, "_send_request", send_request)
        monkeypatch.setattr(WinRMEncryption, "wrap_message", wrap_mock)

        transport = _TransportHTTP("server", ssl=False)
        transport.send(b"message")
        transport.send(b"message 2")

        assert send_mock.call_count == 3
        actual_request1 = send_mock.call_args_list[0][0][0]
        actual_request2 = send_mock.call_args_list[1][0][0]
        actual_request3 = send_mock.call_args_list[2][0][0]

        assert actual_request1.body is None
        assert actual_request1.url == "http://server:5985/wsman"

        assert actual_request2.body == b"wrapped"
        assert (
            actual_request2.headers["content-type"]
            == 'multipart/encrypted;protocol="application/'
            + 'HTTP-SPNEGO-session-encrypted";boundary="Encrypted Boundary"'
        )
        assert actual_request2.url == "http://server:5985/wsman"

        assert actual_request3.body == b"wrapped"
        assert (
            actual_request3.headers["content-type"]
            == 'multipart/encrypted;protocol="application/'
            + 'HTTP-SPNEGO-session-encrypted";boundary="Encrypted Boundary"'
        )
        assert actual_request3.url == "http://server:5985/wsman"

        assert wrap_mock.call_count == 2
        assert wrap_mock.call_args_list[0][0][0] == b"message"
        assert wrap_mock.call_args_list[1][0][0] == b"message 2"

    @pytest.mark.parametrize("reauth_count, expect_success", [(0, False), (1, True), (2, False)])
    def test_send_with_encryption_reauthenticated(
        self, reauth_count: int, expect_success: bool, monkeypatch: pytest.MonkeyPatch, mocker: MockerFixture
    ) -> None:
        # reauth_count 0 is a failure without the auth context changing, the
        # others simulate the keep-alive connection being re-authenticated
        # under the request that many times in a row.
        bodies: list[t.Any] = []
        sessions: list[t.Any] = []
        remaining = {"reauth": reauth_count, "fail": 1 if reauth_count == 0 else 0}

        def send_request(self: _TransportHTTP, request: requests.PreparedRequest, **kwargs: t.Any) -> bytes:
            del kwargs
            assert self.session is not None
            auth = t.cast(HTTPNegotiateAuth, self.session.auth)
            bodies.append(request.body)
            sessions.append(self.session)

            if request.body is None:
                auth.contexts["server"] = mocker.MagicMock()
            elif len(bodies) > 2 and (remaining["reauth"] or remaining["fail"]):
                if remaining["reauth"]:
                    remaining["reauth"] -= 1
                    auth.contexts["server"] = mocker.MagicMock()
                else:
                    remaining["fail"] -= 1
                raise WinRMTransportError("http", 400, "")
            return b"response"

        monkeypatch.setattr(_TransportHTTP, "_send_request", send_request)
        monkeypatch.setattr(
            WinRMEncryption, "wrap_message", mocker.MagicMock(return_value=("multipart/encrypted", b"wrapped"))
        )

        transport = _TransportHTTP("server", ssl=False)
        transport.send(b"message")
        first_session = transport.session

        if not expect_success:
            with pytest.raises(WinRMTransportError):
                transport.send(b"message 2")
            return

        assert transport.send(b"message 2") == b"response"
        # A new session with a new handshake was used to resend the message
        assert bodies == [None, b"wrapped", b"wrapped", None, b"wrapped"]
        assert sessions[2] is first_session
        assert sessions[3] is not first_session
        assert transport.session is sessions[3]
        assert transport.encryption is not None
        assert transport.encryption.context is t.cast(HTTPNegotiateAuth, sessions[3].auth).contexts["server"]

    def test_send_default(self, monkeypatch: pytest.MonkeyPatch, mocker: MockerFixture) -> None:
        response = requests.Response()
        response.status_code = 200
        response._content = b"content"
        response.headers["content-type"] = "application/soap+xml;charset=UTF-8"

        send_mock = mocker.MagicMock()
        send_mock.return_value = response

        monkeypatch.setattr(requests.Session, "send", send_mock)

        transport = _TransportHTTP("server", ssl=True)
        session = transport._build_session()
        transport.session = session
        request = requests.Request("POST", transport.endpoint, data=b"data")
        prep_request = session.prepare_request(request)

        actual = transport._send_request(prep_request)
        assert actual == b"content"
        assert send_mock.call_count == 1
        assert send_mock.call_args[0] == (prep_request,)
        assert send_mock.call_args[1]["timeout"] == (30, 30)

    def test_send_timeout_kwargs(self, monkeypatch: pytest.MonkeyPatch, mocker: MockerFixture) -> None:
        response = requests.Response()
        response.status_code = 200
        response._content = b"content"
        response.headers["content-type"] = "application/soap+xml;charset=UTF-8"

        send_mock = mocker.MagicMock()
        send_mock.return_value = response

        monkeypatch.setattr(requests.Session, "send", send_mock)

        transport = _TransportHTTP("server", ssl=True, connection_timeout=20, read_timeout=25)
        session = transport._build_session()
        transport.session = session
        request = requests.Request("POST", transport.endpoint, data=b"data")
        prep_request = session.prepare_request(request)

        actual = transport._send_request(prep_request)
        assert actual == b"content"
        assert send_mock.call_count == 1
        assert send_mock.call_args[0] == (prep_request,)
        assert send_mock.call_args[1]["timeout"] == (20, 25)

    def test_send_auth_error(self, monkeypatch: pytest.MonkeyPatch, mocker: MockerFixture) -> None:
        response = requests.Response()
        response.status_code = 401

        send_mock = mocker.MagicMock()
        send_mock.return_value = response

        monkeypatch.setattr(requests.Session, "send", send_mock)

        transport = _TransportHTTP("server", ssl=True)
        session = transport._build_session()
        transport.session = session
        request = requests.Request("POST", transport.endpoint, data=b"data")
        prep_request = session.prepare_request(request)

        with pytest.raises(AuthenticationError) as err:
            transport._send_request(prep_request)
        assert str(err.value) == "Failed to authenticate the user None with negotiate"

    def test_send_winrm_error_blank(self, monkeypatch: pytest.MonkeyPatch, mocker: MockerFixture) -> None:
        response = requests.Response()
        response.status_code = 500
        response._content = b""

        send_mock = mocker.MagicMock()
        send_mock.return_value = response

        monkeypatch.setattr(requests.Session, "send", send_mock)

        transport = _TransportHTTP("server", ssl=True)
        session = transport._build_session()
        transport.session = session
        request = requests.Request("POST", transport.endpoint, data=b"data")
        prep_request = session.prepare_request(request)

        with pytest.raises(WinRMTransportError) as err:
            transport._send_request(prep_request)
        assert str(err.value) == "Bad HTTP response returned from the server. Code: 500, Content: ''"
        assert err.value.code == 500
        assert err.value.protocol == "http"
        assert err.value.response_text == ""

    def test_send_winrm_error_content(self, monkeypatch: pytest.MonkeyPatch, mocker: MockerFixture) -> None:
        response = requests.Response()
        response.status_code = 500
        response._content = b"error msg"

        send_mock = mocker.MagicMock()
        send_mock.return_value = response

        monkeypatch.setattr(requests.Session, "send", send_mock)

        transport = _TransportHTTP("server", ssl=True)
        session = transport._build_session()
        transport.session = session
        request = requests.Request("POST", transport.endpoint, data=b"data")
        prep_request = session.prepare_request(request)

        with pytest.raises(WinRMTransportError) as err:
            transport._send_request(prep_request)
        assert str(err.value) == "Bad HTTP response returned from the server. Code: 500, Content: 'error msg'"
        assert err.value.code == 500
        assert err.value.protocol == "http"
        assert err.value.response_text == "error msg"

    def test_send_winrm_encrypted_single(self, monkeypatch: pytest.MonkeyPatch, mocker: MockerFixture) -> None:
        response = requests.Response()
        response.status_code = 200
        response._content = b"content"
        response.headers["content-type"] = (
            'multipart/encrypted;protocol="application/HTTP-SPNEGO-session-encrypted";boundary="Encrypted Boundary"'
        )

        send_mock = mocker.MagicMock()
        send_mock.return_value = response
        unwrap_mock = mocker.MagicMock()
        unwrap_mock.return_value = b"unwrapped content"

        monkeypatch.setattr(requests.Session, "send", send_mock)
        monkeypatch.setattr(WinRMEncryption, "unwrap_message", unwrap_mock)

        transport = _TransportHTTP("server", ssl=False)
        transport.encryption = WinRMEncryption(None, WinRMEncryption.SPNEGO)
        session = transport._build_session()
        transport.session = session
        request = requests.Request("POST", transport.endpoint, data=b"data")
        prep_request = session.prepare_request(request)

        actual = transport._send_request(prep_request)
        assert actual == b"unwrapped content"
        assert send_mock.call_count == 1
        assert send_mock.call_args[0] == (prep_request,)
        assert send_mock.call_args[1]["timeout"] == (30, 30)

        assert unwrap_mock.call_count == 1
        assert unwrap_mock.call_args[0] == (b"content", "Encrypted Boundary")
        assert unwrap_mock.call_args[1] == {}

    def test_send_winrm_encrypted_multiple(self, monkeypatch: pytest.MonkeyPatch, mocker: MockerFixture) -> None:
        response = requests.Response()
        response.status_code = 200
        response._content = b"content"
        response.headers["content-type"] = (
            'multipart/x-multi-encrypted;protocol="application/HTTP-CredSSP-'
            'session-encrypted";boundary="Encrypted Boundary"'
        )

        send_mock = mocker.MagicMock()
        send_mock.return_value = response
        unwrap_mock = mocker.MagicMock()
        unwrap_mock.return_value = b"unwrapped content"

        monkeypatch.setattr(requests.Session, "send", send_mock)
        monkeypatch.setattr(WinRMEncryption, "unwrap_message", unwrap_mock)

        transport = _TransportHTTP("server", ssl=False)
        transport.encryption = WinRMEncryption(None, WinRMEncryption.CREDSSP)
        session = transport._build_session()
        transport.session = session
        request = requests.Request("POST", transport.endpoint, data=b"data")
        prep_request = session.prepare_request(request)

        actual = transport._send_request(prep_request)
        assert actual == b"unwrapped content"
        assert send_mock.call_count == 1
        assert send_mock.call_args[0] == (prep_request,)
        assert send_mock.call_args[1]["timeout"] == (30, 30)

        assert unwrap_mock.call_count == 1
        assert unwrap_mock.call_args[0] == (b"content", "Encrypted Boundary")
        assert unwrap_mock.call_args[1] == {}

    @pytest.mark.parametrize(
        "boundary_param, expected",
        [
            ('boundary="Encrypted Boundary"', "Encrypted Boundary"),
            ("boundary='Encrypted Boundary'", "Encrypted Boundary"),
            ("boundary=EncryptedBoundary", "EncryptedBoundary"),
            ('boundary="Encrypted Boundary";charset="utf-8"', "Encrypted Boundary"),
            ("boundary=EncryptedBoundary;charset=utf-8", "EncryptedBoundary"),
        ],
    )
    def test_send_winrm_encrypted_boundary(
        self, boundary_param: str, expected: str, monkeypatch: pytest.MonkeyPatch, mocker: MockerFixture
    ) -> None:
        response = requests.Response()
        response.status_code = 200
        response._content = b"content"
        response.headers["content-type"] = (
            'multipart/encrypted;protocol="application/HTTP-SPNEGO-session-encrypted";' + boundary_param
        )

        monkeypatch.setattr(requests.Session, "send", mocker.MagicMock(return_value=response))
        unwrap_mock = mocker.MagicMock(return_value=b"unwrapped content")
        monkeypatch.setattr(WinRMEncryption, "unwrap_message", unwrap_mock)

        transport = _TransportHTTP("server", ssl=False)
        transport.encryption = WinRMEncryption(None, WinRMEncryption.SPNEGO)
        transport.session = transport._build_session()
        request = requests.Request("POST", transport.endpoint, data=b"data")

        transport._send_request(transport.session.prepare_request(request))
        assert unwrap_mock.call_args[0] == (b"content", expected)

    def test_close_resets_session(self) -> None:
        transport = _TransportHTTP("server", ssl=False)
        transport.session = transport._build_session()
        transport.encryption = WinRMEncryption(None, WinRMEncryption.SPNEGO)

        transport.close()
        assert transport.session is None
        assert transport.encryption is None

        # Closing again is a no-op
        transport.close()

    @pytest.mark.parametrize(
        "backoff, expected",
        [
            (2.0, [2.0, 4.0, 8.0, 16.0, 32.0, 64.0, 64.0, 64.0]),
            (0.5, [0.5, 1.0, 2.0, 4.0, 8.0, 16.0, 16.0, 16.0]),
        ],
    )
    def test_get_backoff(self, backoff: float, expected: list[float]) -> None:
        # Doubles each attempt and is capped at 32 times the backoff.
        transport = _TransportHTTP("server", reconnection_backoff=backoff)
        assert [transport._get_backoff(a) for a in range(1, 9)] == expected

    @pytest.mark.parametrize(
        "error, retried",
        [
            (requests.exceptions.ReadTimeout(), True),
            (requests.exceptions.ConnectTimeout(), True),
            (requests.exceptions.ConnectionError("reset"), True),
            (requests.exceptions.ChunkedEncodingError(), True),
            (requests.exceptions.SSLError("bad cert"), False),
            (AuthenticationError("denied"), False),
            (WinRMTransportError("http", 500, ""), False),
        ],
    )
    def test_send_transient_error_retry(self, error: Exception, retried: bool, monkeypatch: pytest.MonkeyPatch) -> None:
        sleeps: list[float] = []
        monkeypatch.setattr("pypsrp.wsman.time.sleep", sleeps.append)
        bodies: list[t.Any] = []

        def send_request(self: _TransportHTTP, request: requests.PreparedRequest, **kwargs: t.Any) -> bytes:
            del self, kwargs
            bodies.append(request.body)
            if len(bodies) == 1:
                raise error
            return b"response"

        monkeypatch.setattr(_TransportHTTP, "_send_request", send_request)
        transport = _TransportHTTP("server", ssl=True, auth="basic", username="u", password="p")

        if not retried:
            with pytest.raises(type(error)):
                transport.send(b"message", retries_on_read_timeout=5)
            assert bodies == [b"message"]
            return

        assert transport.send(b"message", retries_on_read_timeout=5) == b"response"
        assert bodies == [b"message", b"message"]
        assert sleeps == [2.0]

    def test_send_transient_error_no_retries(self, monkeypatch: pytest.MonkeyPatch) -> None:
        calls: list[None] = []

        def send_request(self: _TransportHTTP, request: requests.PreparedRequest, **kwargs: t.Any) -> bytes:
            del self, request, kwargs
            calls.append(None)
            raise requests.exceptions.ConnectionError("reset")

        monkeypatch.setattr(_TransportHTTP, "_send_request", send_request)
        monkeypatch.setattr("pypsrp.wsman.time.sleep", _no_sleep)
        transport = _TransportHTTP("server", ssl=True, auth="basic", username="u", password="p")

        with pytest.raises(requests.exceptions.ConnectionError):
            transport.send(b"message")
        assert len(calls) == 1

        calls.clear()
        with pytest.raises(requests.exceptions.ConnectionError):
            transport.send(b"message", retries_on_read_timeout=3)
        assert len(calls) == 4

    def test_send_transient_error_encrypted(self, monkeypatch: pytest.MonkeyPatch, mocker: MockerFixture) -> None:
        # The retry is on a new connection so the auth handshake is redone and
        # the message is encrypted with the new context. A failed handshake
        # is retried too.
        monkeypatch.setattr("pypsrp.wsman.time.sleep", _no_sleep)

        def wrap_message(self: WinRMEncryption, message: bytes) -> tuple[str, bytes]:
            del self
            return "multipart/encrypted", b"wrapped " + message

        monkeypatch.setattr(WinRMEncryption, "wrap_message", wrap_message)
        calls: list[t.Any] = []
        fail_at = {2, 3}

        def send_request(self: _TransportHTTP, request: requests.PreparedRequest, **kwargs: t.Any) -> bytes:
            del kwargs
            assert self.session is not None
            calls.append(request.body)
            if request.body is None:
                t.cast(HTTPNegotiateAuth, self.session.auth).contexts["server"] = mocker.MagicMock()
            if len(calls) in fail_at:
                raise requests.exceptions.ConnectionError("reset")
            return b"response"

        monkeypatch.setattr(_TransportHTTP, "_send_request", send_request)
        transport = _TransportHTTP("server", ssl=False)

        assert transport.send(b"message", retries_on_read_timeout=5) == b"response"
        # handshake, message (reset), handshake (reset), handshake, message
        assert calls == [None, b"wrapped message", None, None, b"wrapped message"]

    @pytest.mark.parametrize(
        "pending_timeout, elapsed, duplicates_allowed",
        [
            (50.0, 10.0, True),
            (50.0, 60.0, False),
            (None, 0.0, True),
        ],
    )
    def test_send_pending_duplicate(
        self,
        pending_timeout: float | None,
        elapsed: float,
        duplicates_allowed: bool,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        sleeps: list[float] = []
        monkeypatch.setattr("pypsrp.wsman.time.sleep", sleeps.append)
        start = 1000.0
        now = {"value": start}
        monkeypatch.setattr("pypsrp.wsman.time.monotonic", lambda: now["value"])
        calls: list[None] = []

        def send_request(self: _TransportHTTP, request: requests.PreparedRequest, **kwargs: t.Any) -> bytes:
            del self, request, kwargs
            calls.append(None)
            if len(calls) == 1:
                raise requests.exceptions.ReadTimeout()
            if len(calls) in (2, 3):
                now["value"] = start + elapsed
                raise WinRMTransportError("http", 500, _INTERNAL_ERROR_FAULT)
            return b"response"

        monkeypatch.setattr(_TransportHTTP, "_send_request", send_request)
        transport = _TransportHTTP("server", ssl=True, auth="basic", username="u", password="p")

        if not duplicates_allowed:
            with pytest.raises(WinRMTransportError):
                transport.send(b"message", retries_on_read_timeout=5, pending_timeout=pending_timeout)
            assert len(calls) == 2
            return

        assert transport.send(b"message", retries_on_read_timeout=5, pending_timeout=pending_timeout) == b"response"
        assert len(calls) == 4
        # The retry backoff then one per duplicate, each counted separately
        assert sleeps == [2.0, 2.0, 4.0]

    def test_send_pending_duplicate_limit_without_timeout(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("pypsrp.wsman.time.sleep", _no_sleep)
        calls: list[None] = []

        def send_request(self: _TransportHTTP, request: requests.PreparedRequest, **kwargs: t.Any) -> bytes:
            del self, request, kwargs
            calls.append(None)
            if len(calls) == 1:
                raise requests.exceptions.ReadTimeout()
            raise WinRMTransportError("http", 500, _INTERNAL_ERROR_FAULT)

        monkeypatch.setattr(_TransportHTTP, "_send_request", send_request)
        transport = _TransportHTTP("server", ssl=True, auth="basic", username="u", password="p")

        with pytest.raises(WinRMTransportError):
            transport.send(b"message", retries_on_read_timeout=2)
        # 1 timeout, then the retry and 2 duplicates before giving up
        assert len(calls) == 4

    def test_send_internal_error_first_attempt_not_retried(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Without a resend the fault is not a duplicate and is raised.
        calls: list[None] = []

        def send_request(self: _TransportHTTP, request: requests.PreparedRequest, **kwargs: t.Any) -> bytes:
            del self, request, kwargs
            calls.append(None)
            raise WinRMTransportError("http", 500, _INTERNAL_ERROR_FAULT)

        monkeypatch.setattr(_TransportHTTP, "_send_request", send_request)
        transport = _TransportHTTP("server", ssl=True, auth="basic", username="u", password="p")

        with pytest.raises(WinRMTransportError):
            transport.send(b"message", retries_on_read_timeout=5, pending_timeout=50)
        assert len(calls) == 1

    @pytest.mark.parametrize(
        "ssl, server, port, path, expected",
        [
            [True, "server", 5986, "wsman", "https://server:5986/wsman"],
            [False, "server", 5985, "wsman", "http://server:5985/wsman"],
            [False, "server", 5985, "iis-wsman", "http://server:5985/iis-wsman"],
            [True, "127.0.0.1", 443, "wsman", "https://127.0.0.1:443/wsman"],
            [False, "2001:0db8:0a0b:12f0:0000:0000:0000:0001", 80, "path", "http://[2001:db8:a0b:12f0::1]:80/path"],
            [False, "2001:db8:a0b:12f0::1", 80, "path", "http://[2001:db8:a0b:12f0::1]:80/path"],
            [
                False,
                "2001:0db8:0a0b:12f0:0001:0001:0001:0001",
                5985,
                "wsman",
                "http://[2001:db8:a0b:12f0:1:1:1:1]:5985/wsman",
            ],
            [False, "FE80::0202:B3FF:FE1E:8329", 5985, "wsman", "http://[fe80::202:b3ff:fe1e:8329]:5985/wsman"],
            [
                True,
                "[2001:0db8:0a0b:12f0:0000:0000:0000:0001]",
                5986,
                "wsman",
                "https://[2001:0db8:0a0b:12f0:0000:0000:0000:0001]:5986/wsman",
            ],
        ],
    )
    def test_endpoint_forms(self, ssl: bool, server: str, port: int, path: str, expected: str) -> None:
        actual = _TransportHTTP._create_endpoint(ssl, server, port, path)
        assert actual == expected
