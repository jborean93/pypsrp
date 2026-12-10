# Copyright: (c) 2018, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

from __future__ import annotations

import ipaddress
import logging
import re
import time
import types
import typing as t
import uuid
import warnings
import xml.etree.ElementTree as ET

import requests
import requests.auth
import urllib3.exceptions
from requests.structures import CaseInsensitiveDict

# requests.packages.urllib3 is just an alias of the urllib3 module that
# requests depends on. Import it directly so it can be resolved statically.
from urllib3.util.retry import Retry

from pypsrp import _pool_manager
from pypsrp._utils import get_hostname
from pypsrp.encryption import WinRMEncryption
from pypsrp.exceptions import (
    AuthenticationError,
    WinRMError,
    WinRMTransportError,
    WSManFaultError,
)
from pypsrp.negotiate import HTTPNegotiateAuth

if t.TYPE_CHECKING:
    import requests_credssp

try:
    from requests_credssp import HttpCredSSPAuth
except ImportError as err:  # pragma: no cover
    _requests_credssp_import_error = "Cannot use CredSSP auth as requests-credssp is not installed: %s" % err

    class _HttpCredSSPAuthMissing:
        def __init__(self, *args: t.Any, **kwargs: t.Any) -> None:
            raise ImportError(_requests_credssp_import_error)

    # Placeholder that fails on use, typed as the real class so the checker
    # sees the same API whether requests-credssp is installed or not.
    HttpCredSSPAuth = t.cast(
        "type[requests_credssp.HttpCredSSPAuth]",
        t.cast(object, _HttpCredSSPAuthMissing),
    )


log = logging.getLogger(__name__)

SUPPORTED_AUTHS = ["basic", "certificate", "credssp", "kerberos", "negotiate", "ntlm"]

# ERROR_INTERNAL_ERROR, returned when a retried Receive has the same message id
# as one the server is still processing.
_ERROR_INTERNAL_ERROR = 0x0000054F

# Extra time on top of the operation timeout the server may take to finish a
# Receive, used to stop waiting for an original Receive after a retry.
_RECEIVE_PENDING_GRACE = 30

# ERROR_KEY_DELETED, a transient failure when creating a shell. It can come
# from DCOM starting wsmprovhost or from WinRS loading the user environment.
_CREATE_RETRY_FAULTS = (0x000003FA, 0x800703FA)
_CREATE_RETRIES = 2
_CREATE_RETRY_DELAY = 0.5


def _is_transient_error(error: BaseException) -> bool:
    # A timeout or the connection being refused or reset, a new connection
    # may recover from these. TLS failures are a ConnectionError but won't
    # be fixed by trying again.
    return isinstance(
        error,
        (requests.exceptions.Timeout, requests.exceptions.ConnectionError, requests.exceptions.ChunkedEncodingError),
    ) and not isinstance(error, requests.exceptions.SSLError)


# The multipart boundary parameter, either double quoted, single quoted or
# unquoted.
_BOUNDARY_PATTERN = re.compile(r"""boundary=(?:"([^"]*)"|'([^']*)'|([^;\s]+))""")

AUTH_KWARGS: dict[str, list[str]] = {
    "certificate": ["certificate_key_pem", "certificate_pem", "certificate_key_password"],
    "credssp": ["credssp_auth_mechanism", "credssp_disable_tlsv1_2", "credssp_minimum_version"],
    "negotiate": ["negotiate_delegate", "negotiate_hostname_override", "negotiate_send_cbt", "negotiate_service"],
}

# [MS-WSMV] 2.2.1 Namespaces
# https://msdn.microsoft.com/en-us/library/ee878420.aspx
NAMESPACES: dict[str, str] = {
    "s": "http://www.w3.org/2003/05/soap-envelope",
    "xs": "http://www.w3.org/2001/XMLSchema",
    "xsi": "http://www.w3.org/2001/XMLSchema-instance",
    "wsa": "http://schemas.xmlsoap.org/ws/2004/08/addressing",
    "wsman": "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd",
    "wsmid": "http://schemas.dmtf.org/wbem/wsman/identify/1/wsmanidentity.xsd",
    "wsmanfault": "http://schemas.microsoft.com/wbem/wsman/1/wsmanfault",
    "cim": "http://schemas.dmtf.org/wbem/wscim/1/common",
    "wsmv": "http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd",
    "cfg": "http://schemas.microsoft.com/wbem/wsman/1/config",
    "sub": "http://schemas.microsoft.com/wbem/wsman/1/subscription",
    "rsp": "http://schemas.microsoft.com/wbem/wsman/1/windows/shell",
    "m": "http://schemas.microsoft.com/wbem/wsman/1/machineid",
    "cert": "http://schemas.microsoft.com/wbem/wsman/1/config/service/certmapping",
    "plugin": "http://schemas.microsoft.com/wbem/wsman/1/config/PluginConfiguration",
    "wsen": "http://schemas.xmlsoap.org/ws/2004/09/enumeration",
    "wsdl": "http://schemas.xmlsoap.org/wsdl",
    "wst": "http://schemas.xmlsoap.org/ws/2004/09/transfer",
    "wsp": "http://schemas.xmlsoap.org/ws/2004/09/policy",
    "wse": "http://schemas.xmlsoap.org/ws/2004/08/eventing",
    "i": "http://schemas.microsoft.com/wbem/wsman/1/cim/interactive.xsd",
    "xml": "http://www.w3.org/XML/1998/namespace",
    "pwsh": "http://schemas.microsoft.com/powershell",
}


class WSManAction:
    # WS-Management URIs
    GET = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Get"
    GET_RESPONSE = "http://schemas.xmlsoap.org/ws/2004/09/transfer/GetResponse"
    PUT = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Put"
    PUT_RESPONSE = "http://schemas.xmlsoap.org/ws/2004/09/transfer/PutResponse"
    CREATE = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create"
    CREATE_RESPONSE = "http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse"
    DELETE = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete"
    DELETE_RESPONSE = "http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse"
    ENUMERATE = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate"
    ENUMERATE_RESPONSE = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/EnumerateResponse"
    PULL = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/Pull"
    PULL_RESPONSE = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/PullResponse"

    # MS-WSMV URIs
    COMMAND = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command"
    COMMAND_RESPONSE = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse"
    CONNECT = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Connect"
    CONNECT_RESPONSE = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ConnectResponse"
    DISCONNECT = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Disconnect"
    DISCONNECT_RESPONSE = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/DisconnectResponse"
    RECEIVE = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive"
    RECEIVE_RESPONSE = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse"
    RECONNECT = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Reconnect"
    RECONNECT_RESPONSE = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReconnectResponse"
    SEND = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Send"
    SEND_RESPONSE = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/SendResponse"
    SIGNAL = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Signal"
    SIGNAL_RESPONSE = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/SignalResponse"


class WSMan:
    def __init__(
        self,
        server: str,
        max_envelope_size: int = 153600,
        operation_timeout: int = 20,
        port: int | None = None,
        username: str | None = None,
        password: str | None = None,
        ssl: bool = True,
        path: str = "wsman",
        auth: str = "negotiate",
        cert_validation: bool | str = True,
        connection_timeout: int = 30,
        encryption: str = "auto",
        proxy: str | None = None,
        no_proxy: bool = False,
        locale: str = "en-US",
        data_locale: str | None = None,
        read_timeout: int = 30,
        reconnection_retries: int = 0,
        reconnection_backoff: float = 2.0,
        **kwargs: t.Any,
    ) -> None:
        """
        Class that handles WSMan transport over HTTP. This exposes a method per
        action that takes in a resource and the header metadata required by
        that resource.

        This is required by the pypsrp.shell.WinRS and
        pypsrp.powershell.RunspacePool in order to connect to the remote host.
        It uses HTTP(S) to send data to the remote host.

        https://msdn.microsoft.com/en-us/library/cc251598.aspx

        :param server: The hostname or IP address of the host to connect to
        :param max_envelope_size: The maximum size of the envelope that can be
            sent to the server. Use update_max_payload_size() to query the
            server for the true value. If this is still the default 153600
            (150 KiB) it is raised to 512000 (500 KiB) when a RunspacePool
            connects to a host with PowerShell 3.0 or newer.
        :param max_envelope_size: The maximum size of a WSMan envelope that
            can be sent to the server
        :param operation_timeout: Indicates that the client expects a response
            or a fault within the specified time.
        :param port: The port to connect to, default is 5986 if ssl=True, else
            5985
        :param username: The username to connect with
        :param password: The password for the above username
        :param ssl: Whether to connect over http or https
        :param path: The WinRM path to connect to
        :param auth: The auth protocol to use; basic, certificate, negotiate,
            credssp. Can also specify ntlm or kerberos to limit the negotiate
            protocol
        :param cert_validation: Whether to validate the server's SSL cert
        :param connection_timeout: The timeout for connecting to the HTTP
            endpoint
        :param read_timeout: The timeout for receiving from the HTTP endpoint
        :param encryption: Controls the encryption setting, default is auto
            but can be set to always or never
        :param proxy: The proxy URL used to connect to the remote host
        :param no_proxy: Whether to ignore any environment proxy vars and
            connect directly to the host endpoint
        :param locale: The wsmv:Locale value to set on each WSMan request. This
            specifies the language in which the client wants response text to
            be translated. The value should be in the format described by
            RFC 3066, with the default being 'en-US'
        :param data_locale: The wsmv:DataLocale value to set on each WSMan
            request. This specifies the format in which numerical data is
            presented in the response text. The value should be in the format
            described by RFC 3066, with the default being the value of locale.
        :param int reconnection_retries: Number of retries when a connection
            to the server cannot be made. A request that was sent is not
            retried, apart from Receive requests on a read timeout
        :param float reconnection_backoff: Number of seconds to backoff in
            between reconnection attempts (first sleeps X, then sleeps 2*X,
            4*X, 8*X, ... up to 32*X)
        :param kwargs: Dynamic kwargs based on the auth protocol set
            # auth='certificate'
            certificate_key_pem: The path to the cert key pem file
            certificate_pem: The path to the cert pem file

            # auth='credssp'
            credssp_auth_mechanism: The sub auth mechanism to use in CredSSP,
                default is 'auto' but can be 'ntlm' or 'kerberos'
            credssp_disable_tlsv1_2: Use TLSv1.0 instead of 1.2
            credssp_minimum_version: The minimum CredSSP server version to
                allow

            # auth in ['negotiate', 'ntlm', 'kerberos']
            negotiate_send_cbt: Whether to send the CBT token on HTTPS
                connections, default is True

            # the below are only relevant when kerberos (or nego used kerb)
            negotiate_delegate: Whether to delegate the Kerb token to extra
                servers (credential delegation), default is False
            negotiate_hostname_override: Override the hostname used when
                building the server SPN
            negotiate_service: Override the service used when building the
                server SPN, default='host'
        """
        log.debug(
            "Initialising WSMan class with maximum envelope size of %d and operation timeout of %s"
            % (max_envelope_size, operation_timeout)
        )
        self.session_id = str(uuid.uuid4())
        self.locale = locale
        self.data_locale = self.locale if data_locale is None else data_locale
        self.transport = _TransportHTTP(
            server,
            port,
            username,
            password,
            ssl,
            path,
            auth,
            cert_validation,
            connection_timeout,
            encryption,
            proxy,
            no_proxy,
            read_timeout,
            reconnection_retries,
            reconnection_backoff,
            **kwargs,
        )
        self.max_envelope_size = max_envelope_size
        self.operation_timeout = operation_timeout

        # register well known namespace prefixes so ElementTree doesn't
        # randomly generate them, saving packet space
        for key, value in NAMESPACES.items():
            ET.register_namespace(key, value)

        # This is the approx max size of a Base64 string that can be sent in a
        # SOAP message payload (PSRP fragment or send input data) to the
        # server. This value is dependent on the server's MaxEnvelopSizekb
        # value set on the WinRM service and the default is different depending
        # on the Windows version. Server 2008 (R2) detaults to 150KiB while
        # newer hosts are 500 KiB and this can be configured manually. Because
        # we don't know the OS version before we connect, we set the default to
        # 150KiB to ensure we are compatible with older hosts. This can be
        # manually adjusted with the max_envelope_size param which is the
        # MaxEnvelopeSizekb value * 1024. Otherwise the
        # update_max_payload_size() function can be called and it will gather
        # this information for you.
        self.max_payload_size = self._calc_envelope_size(max_envelope_size)

    def __enter__(self) -> WSMan:
        return self

    def __exit__(
        self,
        type: type[BaseException] | None,
        value: BaseException | None,
        traceback: types.TracebackType | None,
    ) -> None:
        self.close()

    def command(
        self,
        resource_uri: str,
        resource: ET.Element,
        option_set: OptionSet | None = None,
        selector_set: SelectorSet | None = None,
        timeout: int | None = None,
    ) -> ET.Element:
        res = self.invoke(WSManAction.COMMAND, resource_uri, resource, option_set, selector_set, timeout)
        return t.cast(ET.Element, res.find("s:Body", namespaces=NAMESPACES))  # WSMan always has this present

    def connect(
        self,
        resource_uri: str,
        resource: ET.Element,
        option_set: OptionSet | None = None,
        selector_set: SelectorSet | None = None,
        timeout: int | None = None,
    ) -> ET.Element:
        res = self.invoke(WSManAction.CONNECT, resource_uri, resource, option_set, selector_set, timeout)
        return t.cast(ET.Element, res.find("s:Body", namespaces=NAMESPACES))  # WSMan always has this present

    def create(
        self,
        resource_uri: str,
        resource: ET.Element,
        option_set: OptionSet | None = None,
        selector_set: SelectorSet | None = None,
        timeout: int | None = None,
    ) -> ET.Element:
        retries = 0
        while True:
            try:
                # Each attempt is a new request with a new message id.
                res = self.invoke(WSManAction.CREATE, resource_uri, resource, option_set, selector_set, timeout)
                break
            except WSManFaultError as err:
                if err.code not in _CREATE_RETRY_FAULTS or retries >= _CREATE_RETRIES:
                    raise

                retries += 1
                log.warning(
                    "Create failed with ERROR_KEY_DELETED (code %s), retry %d/%d", err.code, retries, _CREATE_RETRIES
                )
                time.sleep(_CREATE_RETRY_DELAY)

        return t.cast(ET.Element, res.find("s:Body", namespaces=NAMESPACES))  # WSMan always has this present

    def disconnect(
        self,
        resource_uri: str,
        resource: ET.Element,
        option_set: OptionSet | None = None,
        selector_set: SelectorSet | None = None,
        timeout: int | None = None,
    ) -> ET.Element:
        res = self.invoke(WSManAction.DISCONNECT, resource_uri, resource, option_set, selector_set, timeout)
        return t.cast(ET.Element, res.find("s:Body", namespaces=NAMESPACES))  # WSMan always has this present

    def delete(
        self,
        resource_uri: str,
        resource: ET.Element | None = None,
        option_set: OptionSet | None = None,
        selector_set: SelectorSet | None = None,
        timeout: int | None = None,
    ) -> ET.Element:
        res = self.invoke(WSManAction.DELETE, resource_uri, resource, option_set, selector_set, timeout)
        return t.cast(ET.Element, res.find("s:Body", namespaces=NAMESPACES))  # WSMan always has this present

    def enumerate(
        self,
        resource_uri: str,
        resource: ET.Element | None = None,
        option_set: OptionSet | None = None,
        selector_set: SelectorSet | None = None,
        timeout: int | None = None,
    ) -> ET.Element:
        res = self.invoke(WSManAction.ENUMERATE, resource_uri, resource, option_set, selector_set, timeout)
        return t.cast(ET.Element, res.find("s:Body", namespaces=NAMESPACES))  # WSMan always has this present

    def get(
        self,
        resource_uri: str,
        resource: ET.Element | None = None,
        option_set: OptionSet | None = None,
        selector_set: SelectorSet | None = None,
        timeout: int | None = None,
    ) -> ET.Element:
        res = self.invoke(WSManAction.GET, resource_uri, resource, option_set, selector_set, timeout)
        return t.cast(ET.Element, res.find("s:Body", namespaces=NAMESPACES))  # WSMan always has this present

    def pull(
        self,
        resource_uri: str,
        resource: ET.Element | None = None,
        option_set: OptionSet | None = None,
        selector_set: SelectorSet | None = None,
        timeout: int | None = None,
    ) -> ET.Element:
        res = self.invoke(WSManAction.PULL, resource_uri, resource, option_set, selector_set, timeout)
        return t.cast(ET.Element, res.find("s:Body", namespaces=NAMESPACES))  # WSMan always has this present

    def put(
        self,
        resource_uri: str,
        resource: ET.Element | None = None,
        option_set: OptionSet | None = None,
        selector_set: SelectorSet | None = None,
        timeout: int | None = None,
    ) -> ET.Element:
        res = self.invoke(WSManAction.PUT, resource_uri, resource, option_set, selector_set, timeout)
        return t.cast(ET.Element, res.find("s:Body", namespaces=NAMESPACES))  # WSMan always has this present

    def receive(
        self,
        resource_uri: str,
        resource: ET.Element,
        option_set: OptionSet | None = None,
        selector_set: SelectorSet | None = None,
        timeout: int | None = None,
    ) -> ET.Element:
        # Receiving data can fail if the connection drops, for example when
        # the server has bounced the network adapter. Sending the exact same
        # request, with the same message id, on a new connection will return
        # the same data so we can safely retry
        res = self.invoke(
            WSManAction.RECEIVE,
            resource_uri,
            resource,
            option_set,
            selector_set,
            timeout,
            retries_on_read_timeout=5,
        )
        return t.cast(ET.Element, res.find("s:Body", namespaces=NAMESPACES))  # WSMan always has this present

    def reconnect(
        self,
        resource_uri: str,
        resource: ET.Element | None = None,
        option_set: OptionSet | None = None,
        selector_set: SelectorSet | None = None,
        timeout: int | None = None,
    ) -> ET.Element:
        res = self.invoke(WSManAction.RECONNECT, resource_uri, resource, option_set, selector_set, timeout)
        return t.cast(ET.Element, res.find("s:Body", namespaces=NAMESPACES))  # WSMan always has this present

    def send(
        self,
        resource_uri: str,
        resource: ET.Element,
        option_set: OptionSet | None = None,
        selector_set: SelectorSet | None = None,
        timeout: int | None = None,
    ) -> ET.Element:
        res = self.invoke(WSManAction.SEND, resource_uri, resource, option_set, selector_set, timeout)
        return t.cast(ET.Element, res.find("s:Body", namespaces=NAMESPACES))  # WSMan always has this present

    def signal(
        self,
        resource_uri: str,
        resource: ET.Element,
        option_set: OptionSet | None = None,
        selector_set: SelectorSet | None = None,
        timeout: int | None = None,
    ) -> ET.Element:
        res = self.invoke(WSManAction.SIGNAL, resource_uri, resource, option_set, selector_set, timeout)
        return t.cast(ET.Element, res.find("s:Body", namespaces=NAMESPACES))  # WSMan always has this present

    def get_server_config(
        self,
        uri: str = "config",
    ) -> ET.Element:
        resource_uri = "http://schemas.microsoft.com/wbem/wsman/1/%s" % uri
        log.debug("Getting server config with URI %s" % resource_uri)
        return self.get(resource_uri)

    def update_max_payload_size(
        self,
        max_payload_size: int | None = None,
    ) -> None:
        """
        Updates the MaxEnvelopeSize set on the current WSMan object for all
        future requests, and the max_payload_size derived from it.

        :param max_payload_size: Despite the name this is the max envelope size
            in bytes, the server's MaxEnvelopeSizekb * 1024. If not set then
            the size is retrieved dynamically from the server
        """
        max_envelope_size = max_payload_size
        if max_envelope_size is None:
            config = self.get_server_config()
            max_size_kb_et = config.find("cfg:Config/cfg:MaxEnvelopeSizekb", namespaces=NAMESPACES)
            max_size_kb = max_size_kb_et.text if max_size_kb_et is not None else ""
            max_envelope_size = int(max_size_kb or "0") * 1024

        # The size is calculated before max_envelope_size is updated, the
        # header used for it includes the current value.
        max_payload_size = self._calc_envelope_size(max_envelope_size)
        self.max_envelope_size = max_envelope_size
        self.max_payload_size = max_payload_size

    def invoke(
        self,
        action: str,
        resource_uri: str,
        resource: ET.Element | None,
        option_set: OptionSet | None = None,
        selector_set: SelectorSet | None = None,
        timeout: int | None = None,
        *,
        retries_on_read_timeout: int = 0,
    ) -> ET.Element:
        """
        Send a generic WSMan request to the host.

        :param action: The action to run, this relates to the wsa:Action header
            field.
        :param resource_uri: The resource URI that the action relates to, this
          relates to the wsman:ResourceURI header field.
        :param resource: This is an optional xml.etree.ElementTree Element to
            be added to the s:Body section.
        :param option_set: a wsman.OptionSet to add to the request
        :param selector_set: a wsman.SelectorSet to add to the request
        :param timeout: Override the default wsman:OperationTimeout value for
            the request, this should be an int in seconds.
        :param retries_on_read_timeout: The number of times to resend the
            same request on a new connection if it fails with a timeout or the
            connection is refused or reset. Only use this for requests that
            are safe to repeat, like Receive.
        :return: The ET Element of the response XML from the server
        """
        s = NAMESPACES["s"]
        envelope = ET.Element("{%s}Envelope" % s)

        http_timeout = None
        if timeout:
            # Failsafe if the operation timeout exceeds we don't want the
            # request to hang indefinitely. The HTTP timeout needs to be more
            # than the WSMan timeout as we cannot guarantee a WSMan response
            # until the operation timeout is hit.
            http_timeout = timeout + 2

        message_id, header = self._create_header(action, resource_uri, option_set, selector_set, timeout)
        message_id = f"uuid:{message_id}"
        envelope.append(header)

        body = ET.SubElement(envelope, "{%s}Body" % s)
        if resource is not None:
            body.append(resource)

        xml = ET.tostring(envelope, encoding="utf-8", method="xml")

        try:
            response = self.transport.send(
                xml,
                retries_on_read_timeout=retries_on_read_timeout,
                timeout=http_timeout,
                pending_timeout=(timeout or self.operation_timeout) + _RECEIVE_PENDING_GRACE,
            )
        except WinRMTransportError as err:
            try:
                # try and parse the XML and get the WSManFault
                raise self._parse_wsman_fault(err.response_text)
            except ET.ParseError:
                # no XML message is present so not a WSManFault error
                log.error(
                    "Failed to parse WSManFault message on WinRM error response, raising original WinRMTransportError"
                )
                raise err

        response_xml = ET.fromstring(response)
        relates_to_et = response_xml.find("s:Header/wsa:RelatesTo", namespaces=NAMESPACES)
        relates_to = relates_to_et.text if relates_to_et is not None else ""

        if message_id != relates_to:
            raise WinRMError(
                "Received related id does not match related expected message id: Sent: %s, Received: %s"
                % (message_id, relates_to)
            )
        return response_xml

    def _calc_envelope_size(
        self,
        max_envelope_size: int,
    ) -> int:
        # get a mock Header which should cover most cases where large fragments
        # are used
        empty_uuid = "00000000-0000-0000-0000-000000000000"

        selector_set = SelectorSet()
        selector_set.add_option("ShellId", empty_uuid)
        _, header = self._create_header(
            WSManAction.SEND, "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd", selector_set=selector_set
        )

        # get a skeleton Body to calculate the size without the payload
        rsp = NAMESPACES["rsp"]
        send = ET.Element("{%s}Send" % rsp)
        ET.SubElement(send, "{%s}Stream" % rsp, Name="stdin", CommandId=empty_uuid).text = ""

        envelope = ET.Element("{%s}Envelope" % NAMESPACES["s"])
        envelope.append(header)
        envelope.append(send)
        envelope = ET.tostring(envelope, encoding="utf-8", method="xml")

        # add the Header and Envelope and pad some extra bytes to cover
        # slightly different scenarios, multiple options, different body types
        # while this isn't perfect it's better than wasting CPU cycles
        # calculating it per message and a few bytes don't make too much of a
        # difference
        envelope_size = len(envelope) + 256
        max_bytes_size = max_envelope_size - envelope_size

        # The server limits the size of the HTTP body, so when message
        # encryption is used the wrapped message must fit in the envelope
        # size. CredSSP wraps each 16KiB chunk separately, which adds a lot
        # more overhead than the other protocols.
        if getattr(self.transport, "wrap_required", False):
            protocol = WinRMEncryption.KERBEROS  # Longest non-CredSSP protocol name, used as an upper bound.
            if getattr(self.transport, "auth", None) == "credssp":
                protocol = WinRMEncryption.CREDSSP
            max_bytes_size -= WinRMEncryption.max_overhead(protocol, max_envelope_size)

        # Data is sent as Base64 encoded which inflates the size, we need to
        # calculate how large that can be
        base64_size = int(max_bytes_size / 4 * 3)
        return base64_size

    def _create_header(
        self,
        action: str,
        resource_uri: str,
        option_set: OptionSet | None = None,
        selector_set: SelectorSet | None = None,
        timeout: int | None = None,
    ) -> tuple[str, ET.Element]:
        log.debug(
            "Creating WSMan header (Action: %s, Resource URI: %s, Option Set: %s, Selector Set: %s",
            action,
            resource_uri,
            option_set,
            selector_set,
        )
        s = NAMESPACES["s"]
        wsa = NAMESPACES["wsa"]
        wsman = NAMESPACES["wsman"]
        wsmv = NAMESPACES["wsmv"]
        xml = NAMESPACES["xml"]

        header = ET.Element("{%s}Header" % s)

        ET.SubElement(header, "{%s}Action" % wsa, attrib={"{%s}mustUnderstand" % s: "true"}).text = action

        ET.SubElement(
            header,
            "{%s}DataLocale" % wsmv,
            attrib={"{%s}mustUnderstand" % s: "false", "{%s}lang" % xml: self.data_locale},
        )

        ET.SubElement(
            header, "{%s}Locale" % wsman, attrib={"{%s}mustUnderstand" % s: "false", "{%s}lang" % xml: self.locale}
        )

        ET.SubElement(header, "{%s}MaxEnvelopeSize" % wsman, attrib={"{%s}mustUnderstand" % s: "true"}).text = str(
            self.max_envelope_size
        )

        message_id = str(uuid.uuid4()).upper()
        ET.SubElement(header, "{%s}MessageID" % wsa).text = "uuid:%s" % message_id

        ET.SubElement(header, "{%s}OperationTimeout" % wsman).text = "PT%sS" % str(timeout or self.operation_timeout)

        reply_to = ET.SubElement(header, "{%s}ReplyTo" % wsa)
        ET.SubElement(
            reply_to, "{%s}Address" % wsa, attrib={"{%s}mustUnderstand" % s: "true"}
        ).text = "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous"

        ET.SubElement(header, "{%s}ResourceURI" % wsman, attrib={"{%s}mustUnderstand" % s: "true"}).text = resource_uri

        ET.SubElement(header, "{%s}SessionId" % wsmv, attrib={"{%s}mustUnderstand" % s: "false"}).text = (
            "uuid:%s" % str(self.session_id).upper()
        )

        ET.SubElement(header, "{%s}To" % wsa).text = self.transport.endpoint

        if option_set is not None:
            header.append(option_set.pack())

        if selector_set is not None:
            header.append(selector_set.pack())

        return message_id, header

    def close(self) -> None:
        self.transport.close()

    @staticmethod
    def _parse_wsman_fault(xml_text: str) -> WSManFaultError:
        xml = ET.fromstring(xml_text)
        code: str | int | None = None
        reason = None
        machine = None
        provider = None
        provider_path = None
        provider_fault = None

        fault = xml.find("s:Body/s:Fault", namespaces=NAMESPACES)
        if fault is not None:
            code_info = fault.find("s:Code/s:Subcode/s:Value", namespaces=NAMESPACES)
            if code_info is not None:
                code = code_info.text
            else:
                code_info = fault.find("s:Code/s:Value", namespaces=NAMESPACES)
                if code_info is not None:
                    code = code_info.text

            reason_info = fault.find("s:Reason/s:Text", namespaces=NAMESPACES)
            if reason_info is not None:
                reason = reason_info.text

        wsman_fault = fault.find("s:Detail/wsmanfault:WSManFault", namespaces=NAMESPACES) if fault is not None else None
        if wsman_fault is not None:
            code = wsman_fault.attrib.get("Code", code)
            machine = wsman_fault.attrib.get("Machine")

            message_info = wsman_fault.find("wsmanfault:Message", namespaces=NAMESPACES)
            if message_info is not None:
                # message may still not be set, fall back to the existing
                # reason value from the base soap Fault element
                reason = message_info.text or reason

            provider_info = wsman_fault.find("wsmanfault:Message/wsmanfault:ProviderFault", namespaces=NAMESPACES)
            if provider_info is not None:
                provider = provider_info.attrib.get("provider")
                provider_path = provider_info.attrib.get("path")
                provider_fault = provider_info.text

        # lastly try and cleanup the value of the parameters
        try:
            code = int(code or "")
        except (TypeError, ValueError):
            pass

        reason = reason.strip() if reason else None
        provider_fault = provider_fault.strip() if provider_fault else None

        return WSManFaultError(code, machine, reason, provider, provider_path, provider_fault)


class _WSManSet:
    def __init__(
        self,
        element_name: str,
        child_element_name: str,
        must_understand: bool,
    ) -> None:
        self.element_name = element_name
        self.child_element_name = child_element_name
        self.must_understand = must_understand
        self.values: list[tuple[str, str, dict[str, str]]] = []

    def __str__(self) -> str:
        # can't just str({}) as the ordering is important
        entry_values = []
        for value in self.values:
            entry_values.append("'%s': '%s'" % (value[0], value[1]))

        string_value = "{%s}" % ", ".join(entry_values)
        return string_value

    def add_option(
        self,
        name: str,
        value: str,
        attributes: dict[str, str] | None = None,
    ) -> None:
        attributes = attributes if attributes is not None else {}
        self.values.append((name, value, attributes))

    def pack(self) -> ET.Element:
        s = NAMESPACES["s"]
        wsman = NAMESPACES["wsman"]
        element = ET.Element("{%s}%s" % (wsman, self.element_name))
        if self.must_understand:
            element.attrib["{%s}mustUnderstand" % s] = "true"

        for key, value, attributes in self.values:
            ET.SubElement(element, "{%s}%s" % (wsman, self.child_element_name), Name=key, attrib=attributes).text = str(
                value
            )

        return element


class OptionSet(_WSManSet):
    def __init__(self) -> None:
        super().__init__("OptionSet", "Option", True)


class SelectorSet(_WSManSet):
    def __init__(self) -> None:
        super().__init__("SelectorSet", "Selector", False)


# this should not be used outside of this class
class _TransportHTTP:
    def __init__(
        self,
        server: str,
        port: int | None = None,
        username: str | None = None,
        password: str | None = None,
        ssl: bool = True,
        path: str = "wsman",
        auth: str = "negotiate",
        cert_validation: bool | str = True,
        connection_timeout: int = 30,
        encryption: str = "auto",
        proxy: str | None = None,
        no_proxy: bool = False,
        read_timeout: int = 30,
        reconnection_retries: int = 0,
        reconnection_backoff: float = 2.0,
        **kwargs: t.Any,
    ) -> None:
        self.server = server
        self.port = port if port is not None else (5986 if ssl else 5985)
        self.username = username
        self.password = password
        self.ssl = ssl
        self.path = path

        if auth not in SUPPORTED_AUTHS:
            raise ValueError(
                "The specified auth '%s' is not supported, please select one of '%s'"
                % (auth, ", ".join(SUPPORTED_AUTHS))
            )
        self.auth = auth
        self.cert_validation = cert_validation
        self.connection_timeout = connection_timeout
        self.read_timeout = read_timeout
        self.reconnection_retries = reconnection_retries
        self.reconnection_backoff = reconnection_backoff

        # determine the message encryption logic
        if encryption not in ["auto", "always", "never"]:
            raise ValueError("The encryption value '%s' must be auto, always, or never" % encryption)
        enc_providers = ["credssp", "kerberos", "negotiate", "ntlm"]
        if ssl:
            # msg's are automatically encrypted with TLS, we only want message
            # encryption if always was specified
            self.wrap_required = encryption == "always"
            if self.wrap_required and self.auth not in enc_providers:
                raise ValueError(
                    (
                        "Cannot use message encryption with auth '%s', either set encryption='auto' or use one of the "
                        + "following auth providers: %s"
                    )
                    % (self.auth, ", ".join(enc_providers))
                )
        else:
            # msg's should always be encrypted when not using SSL, unless the
            # user specifies to never encrypt
            self.wrap_required = not encryption == "never"
            if self.wrap_required and self.auth not in enc_providers:
                raise ValueError(
                    (
                        "Cannot use message encryption with auth '%s', either set encryption='never', use ssl=True or "
                        + "use one of the following auth providers: %s"
                    )
                    % (self.auth, ", ".join(enc_providers))
                )
        self.encryption: WinRMEncryption | None = None

        self.proxy = proxy
        self.no_proxy = no_proxy

        self.certificate_key_pem: str | None = None
        self.certificate_pem: str | None = None
        self.certificate_key_password: str | None = None
        for kwarg_list in AUTH_KWARGS.values():
            for kwarg in kwarg_list:
                setattr(self, kwarg, kwargs.get(kwarg, None))

        self.endpoint = self._create_endpoint(self.ssl, self.server, self.port, self.path)
        log.debug(
            "Initialising HTTP transport for endpoint: %s, user: %s, auth: %s"
            % (self.endpoint, self.username, self.auth)
        )
        self.session: requests.Session | None = None

        # used when building tests, keep commented out
        # self._test_messages = []

    def close(self) -> None:
        if self.session:
            self.session.close()

        # A new session means a new auth context, so the encryption state
        # from the old one can't be reused.
        self.session = None
        self.encryption = None

    def _get_backoff(self, attempt: int) -> float:
        # attempt is 1 for the first retry, this sleeps X, 2*X, 4*X, ... up to
        # 32*X so a large retry count doesn't produce an absurd wait.
        return self.reconnection_backoff * (2 ** (min(attempt, 6) - 1))

    def send(
        self,
        message: bytes,
        *,
        retries_on_read_timeout: int = 0,
        timeout: int | float | tuple[int | float, int | float] | None = None,
        pending_timeout: float | None = None,
    ) -> bytes:
        """Sends the message and returns the response.

        :param message: The WSMan message to send.
        :param retries_on_read_timeout: The number of times to resend the
            message on a new connection after a timeout or the connection is
            refused or reset. The message is resent as is so it must be safe to
            repeat, like a Receive.
        :param timeout: The HTTP timeout to use for the request.
        :param pending_timeout: When a resent message is rejected because the
            server is still processing the original, keep resending until this
            many seconds have passed since the message was first sent. If not
            set this is limited to retries_on_read_timeout attempts instead.
        :return: The response bytes.
        """
        # The endpoint is always built with a host by _create_endpoint().
        hostname = t.cast(str, get_hostname(self.endpoint))
        if self.session is None:
            self.session = self._build_session()

        attempt = 0
        duplicates = 0
        first_sent = time.monotonic()
        reauthenticated = False
        while True:
            # need to send an initial blank message to setup the security
            # context required for encryption
            if self.wrap_required and not self.encryption:
                request = requests.Request("POST", self.endpoint, data=None)
                prep_request = self.session.prepare_request(request)

                try:
                    self._send_request(prep_request, timeout=timeout)
                except Exception as e:
                    if not _is_transient_error(e) or attempt >= retries_on_read_timeout:
                        raise

                    attempt += 1
                    log.warning(
                        "%s during initial authentication request, retry %d/%d",
                        type(e).__name__,
                        attempt,
                        retries_on_read_timeout,
                        exc_info=True,
                    )
                    time.sleep(self._get_backoff(attempt))
                    continue

                # wrap_required is only set for auth providers that use one of these auth types.
                session_auth = t.cast("requests_credssp.HttpCredSSPAuth | HTTPNegotiateAuth", self.session.auth)
                protocol = WinRMEncryption.SPNEGO
                if isinstance(session_auth, HttpCredSSPAuth):
                    protocol = WinRMEncryption.CREDSSP
                elif session_auth.contexts[hostname].response_auth_header == "kerberos":
                    # When Kerberos (not Negotiate) was used, we need to send a special protocol value and not SPNEGO.
                    protocol = WinRMEncryption.KERBEROS

                self.encryption = WinRMEncryption(session_auth.contexts[hostname], protocol)

            if log.isEnabledFor(logging.DEBUG):
                log.debug("Sending message on attempt %d: %s" % (attempt, message.decode("utf-8")))
            # for testing, keep commented out
            # self._test_messages.append({"request": message.decode('utf-8'),
            #                             "response": None})

            # We cannot use copy.copy as it still is a ref to the original. The
            # session always uses a CaseInsensitiveDict for the headers.
            headers = t.cast(CaseInsensitiveDict[str | bytes], self.session.headers).copy()
            if self.wrap_required:
                # The encryption context is set up above when wrapping is required.
                content_type, payload = t.cast(WinRMEncryption, self.encryption).wrap_message(message)
                protocol = self.encryption.protocol if self.encryption else WinRMEncryption.SPNEGO
                type_header = '%s;protocol="%s";boundary="Encrypted Boundary"' % (content_type, protocol)
                headers.update(
                    {
                        "Content-Type": type_header,
                        "Content-Length": str(len(payload)),
                    }
                )
            else:
                payload = message
                headers["Content-Type"] = "application/soap+xml;charset=UTF-8"

            request = requests.Request("POST", self.endpoint, data=payload, headers=headers)
            prep_request = self.session.prepare_request(request)
            sent_encryption = self.encryption
            try:
                return self._send_request(
                    prep_request,
                    timeout=timeout,
                )
            except Exception as e:
                if _is_transient_error(e) and attempt < retries_on_read_timeout:
                    # The failed connection is discarded so the message is
                    # resent on a new one, which needs a new auth context for
                    # the encryption.
                    self.encryption = None

                    attempt += 1
                    log.warning(
                        "%s during WSMan request, retry %d/%d",
                        type(e).__name__,
                        attempt,
                        retries_on_read_timeout,
                        exc_info=True,
                    )
                    time.sleep(self._get_backoff(attempt))
                    continue

                if attempt > 0 and self._is_pending_duplicate(
                    e, first_sent, duplicates, pending_timeout, retries_on_read_timeout
                ):
                    # The server still has the original message, it had
                    # nothing to send back when the connection dropped. It
                    # rejects the resent one until the original produces data
                    # or reaches the operation timeout, then the resent message
                    # gets that result.
                    duplicates += 1
                    log.warning("Server is still processing the original request, resending (%d)", duplicates)
                    time.sleep(self._get_backoff(duplicates))
                    continue

                # If the keep-alive connection was closed, the request goes out
                # on a new connection which the auth handler authenticates
                # with a new context. The body was still encrypted with the old
                # one so the server rejects it. The server has then seen data
                # it couldn't decrypt so the new context can't be used either,
                # start again on a new connection and resend the message.
                if (
                    sent_encryption is None
                    or reauthenticated
                    or self._get_auth_context(hostname) is sent_encryption.context
                ):
                    raise

                log.warning(
                    "Connection was re-authenticated while sending an encrypted message, resending on a new connection"
                )
                reauthenticated = True
                self.close()
                self.session = self._build_session()

    @staticmethod
    def _is_pending_duplicate(
        error: Exception,
        first_sent: float,
        duplicates: int,
        pending_timeout: float | None,
        retries: int,
    ) -> bool:
        if not isinstance(error, WinRMTransportError) or not error.response_text:
            return False

        try:
            code = WSMan._parse_wsman_fault(error.response_text).code
        except ET.ParseError:
            return False

        if code != _ERROR_INTERNAL_ERROR:
            return False

        if pending_timeout is None:
            return duplicates < retries

        return time.monotonic() - first_sent < pending_timeout

    def _get_auth_context(self, hostname: str) -> t.Any:
        # The auth handlers that support message encryption store the
        # context for each host in contexts.
        contexts: dict[str, t.Any] = getattr(t.cast(requests.Session, self.session).auth, "contexts", {})
        return contexts.get(hostname)

    def _send_request(
        self,
        request: requests.PreparedRequest,
        timeout: int | float | tuple[int | float, int | float] | None = None,
    ) -> bytes:
        # The session is always built in send() before this is called.
        session = t.cast(requests.Session, self.session)
        response = session.send(
            request,
            timeout=timeout if timeout is not None else (self.connection_timeout, self.read_timeout),
        )

        content_type = response.headers.get("content-type", "")
        if content_type.startswith("multipart/encrypted;") or content_type.startswith("multipart/x-multi-encrypted;"):
            # The server always includes the boundary for an encrypted payload
            # and the encryption context is set up when it is used.
            boundary_match = t.cast(re.Match[str], _BOUNDARY_PATTERN.search(content_type))
            boundary = next(g for g in boundary_match.groups() if g is not None)
            encryption = t.cast(WinRMEncryption, self.encryption)
            response_content = encryption.unwrap_message(response.content, boundary)
            encrypted = True
        else:
            response_content = response.content
            encrypted = False

        def get_response_text() -> str:
            # Decoding the response is only needed for logging and errors.
            if encrypted:
                return response_content.decode()
            return response.text if response_content else ""

        if log.isEnabledFor(logging.DEBUG):
            log.debug("Received message: %s", get_response_text())
        # for testing, keep commented out
        # self._test_messages[-1]['response'] = response_text
        try:
            response.raise_for_status()
        except requests.HTTPError as err:
            response = err.response
            if response.status_code == 401:
                raise AuthenticationError("Failed to authenticate the user %s with %s" % (self.username, self.auth))
            else:
                code = response.status_code
                raise WinRMTransportError("http", code, get_response_text())

        return response_content

    def _build_session(self) -> requests.Session:
        log.debug("Building requests session with auth %s" % self.auth)
        self._suppress_library_warnings()

        session = requests.Session()
        session.headers["User-Agent"] = "Python PSRP Client"

        # requests defaults to 'Accept-Encoding: gzip, default' which normally doesn't matter on vanila WinRM but for
        # Exchange endpoints hosted on IIS they actually compress it with 1 of the 2 algorithms. By explicitly setting
        # identity we are telling the server not to transform (compress) the data using the HTTP methods which we don't
        # support. https://tools.ietf.org/html/rfc7231#section-5.3.4
        session.headers["Accept-Encoding"] = "identity"

        # get the env requests settings
        session.trust_env = True
        settings = session.merge_environment_settings(
            url=self.endpoint, proxies={}, stream=None, verify=None, cert=None
        )

        # set the proxy config
        session.proxies = settings["proxies"]
        proxy_key = "https" if self.ssl else "http"
        if self.proxy is not None:
            session.proxies = {
                proxy_key: self.proxy,
            }
        elif self.no_proxy:
            # requests treats a False proxy value as disabled.
            session.proxies = {
                proxy_key: False,  # pyright: ignore[reportAttributeAccessIssue]
            }

        # Only retry when the connection could not be made, the request was
        # not sent so it is safe to try again. Once sent it may have been
        # processed and most WSMan operations are not safe to repeat, with
        # message encryption the server may also reject the same encrypted
        # body. Receive handles its own retries on a read timeout.
        retries = Retry(
            total=self.reconnection_retries,
            connect=self.reconnection_retries,
            read=0,
            status=0,
            backoff_factor=self.reconnection_backoff,
        )

        session.mount(
            "http://",
            _pool_manager.create_request_adapter(max_retries=retries),
        )
        session.mount(
            "https://",
            _pool_manager.create_request_adapter(max_retries=retries, key_password=self.certificate_key_password),
        )

        # set cert validation config
        session.verify = self.cert_validation

        # if cert_validation is a bool (no path specified), not False and there
        # are env settings for verification, set those env settings
        if isinstance(self.cert_validation, bool) and self.cert_validation and settings["verify"] is not None:
            session.verify = settings["verify"]

        build_auth = getattr(self, "_build_auth_%s" % self.auth)
        build_auth(session)
        return session

    def _build_auth_basic(self, session: requests.Session) -> None:
        if self.username is None:
            raise ValueError("For basic auth, the username must be specified")
        if self.password is None:
            raise ValueError("For basic auth, the password must be specified")

        session.auth = requests.auth.HTTPBasicAuth(username=self.username, password=self.password)

    def _build_auth_certificate(self, session: requests.Session) -> None:
        if self.certificate_key_pem is None:
            raise ValueError(
                "For certificate auth, the path to the certificate key pem file must be specified with "
                + "certificate_key_pem"
            )
        if self.certificate_pem is None:
            raise ValueError(
                "For certificate auth, the path to the certificate pem file must be specified with certificate_pem"
            )
        if self.ssl is False:
            raise ValueError("For certificate auth, SSL must be used")

        # requests does not expose the password through the cert tuple. If set
        # it'll be passed to urllib3 through the custom adapter created for the
        # session.
        session.cert = (self.certificate_pem, self.certificate_key_pem)
        session.headers["Authorization"] = "http://schemas.dmtf.org/wbem/wsman/1/wsman/secprofile/https/mutual"

    def _build_auth_credssp(self, session: requests.Session) -> None:
        if self.username is None:
            raise ValueError("For credssp auth, the username must be specified")
        if self.password is None:
            raise ValueError("For credssp auth, the password must be specified")

        kwargs = self._get_auth_kwargs("credssp")
        session.auth = HttpCredSSPAuth(username=self.username, password=self.password, **kwargs)

    def _build_auth_kerberos(self, session: requests.Session) -> None:
        self._build_auth_negotiate(session, "kerberos")

    def _build_auth_negotiate(self, session: requests.Session, auth_provider: str = "negotiate") -> None:
        kwargs = self._get_auth_kwargs("negotiate")

        session.auth = HTTPNegotiateAuth(
            username=self.username,
            password=self.password,
            auth_provider=auth_provider,
            wrap_required=self.wrap_required,
            **kwargs,
        )

    def _build_auth_ntlm(self, session: requests.Session) -> None:
        self._build_auth_negotiate(session, "ntlm")

    def _get_auth_kwargs(self, auth_provider: str) -> dict[str, t.Any]:
        kwargs: dict[str, t.Any] = {}
        for kwarg in AUTH_KWARGS[auth_provider]:
            kwarg_value = getattr(self, kwarg, None)
            if kwarg_value is not None:
                kwarg_key = kwarg[len(auth_provider) + 1 :]
                kwargs[kwarg_key] = kwarg_value

        return kwargs

    def _suppress_library_warnings(self) -> None:
        # try to suppress known warnings from requests if possible
        try:
            # Removed in urllib3 v2, the AttributeError is ignored below.
            warnings.simplefilter("ignore", category=getattr(urllib3.exceptions, "InsecurePlatformWarning"))
        except:  # noqa: E722  # pragma: no cover
            pass

        try:
            # Removed in urllib3 v2, the AttributeError is ignored below.
            warnings.simplefilter("ignore", category=getattr(urllib3.exceptions, "SNIMissingWarning"))
        except:  # noqa: E722  # pragma: no cover
            pass

        # if we're explicitly ignoring validation, try to suppress
        # InsecureRequestWarning, since the user opted-in
        if self.cert_validation is False:
            try:
                warnings.simplefilter("ignore", category=urllib3.exceptions.InsecureRequestWarning)
            except:  # noqa: E722  # pragma: no cover
                pass

    @staticmethod
    def _create_endpoint(
        ssl: bool,
        server: str,
        port: int,
        path: str,
    ) -> str:
        scheme = "https" if ssl else "http"

        # Check if the server is an IPv6 Address, enclose in [] if it is
        try:
            address = ipaddress.IPv6Address(server)
        except ipaddress.AddressValueError:
            pass
        else:
            server = "[%s]" % address.compressed

        endpoint = "%s://%s:%s/%s" % (scheme, server, port, path)
        return endpoint
