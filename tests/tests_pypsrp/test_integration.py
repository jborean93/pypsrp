import collections.abc as c
import hashlib
import os
import pathlib
import random
import uuid

import pytest

from pypsrp.client import Client, CompressionMethod, FileShare
from pypsrp.complex_objects import ObjectMeta
from pypsrp.exceptions import WinRMError
from pypsrp.powershell import PowerShell, RunspacePool
from pypsrp.shell import Process, SignalCode, WinRS
from pypsrp.wsman import WSMan


@pytest.fixture(scope="function")
def functional_transports() -> c.Iterator[list[WSMan]]:
    """
    This runs the same test over multiple auth providers and on SSL/Without.
    It requires a specific host configuration of the target endpoint and for
    this config to be defined by the following environment varaibles;

    PYPSRP_RUN_INTEGRATION: if set to anything then these tests will run
    PYPSRP_SERVER: The hostname or IP of the endpoint to test on
    PYPSRP_USERNAME: The username that is an admin on the remote host
    PYPSRP_PASSWORD: THe password for the username
    PYPSRP_CERT_DIR: The directory where the cert.pem and cert_key.pem is
        located for certificate auth. If not defined then certificate auth will
        not be tested. An encrypted key with the key PYPSRP_PASSWORD is also
        tested if cert_enc_key.pem is found in the directory.

    Here is the test matrix that is run on each test
        http with negotiate
        http with ntlm
        http with credssp
        https with negotiate
        https with ntlm
        https with credssp
        https with basic
        https with cert (depends on env var)

    Each http test has message encryption enabled while the https tests do not.
    """
    run = os.environ.get("PYPSRP_RUN_INTEGRATION", None)
    if run is None:
        pytest.skip("Skipping CI functional tests because PYPSRP_RUN_INTEGRATION has not been set")

    username = os.environ["PYPSRP_USERNAME"]
    password = os.environ["PYPSRP_PASSWORD"]
    server = os.environ["PYPSRP_SERVER"]
    cert_dir = os.environ.get("PYPSRP_CERT_DIR", None)
    http_port = int(os.environ.get("PYPSRP_HTTP_PORT", 5985))
    https_port = int(os.environ.get("PYPSRP_HTTPS_PORT", 5986))

    # can't really test kerberos in CI so it is missing from this list
    auths = ["negotiate", "ntlm", "credssp"]
    auths_ssl: list[tuple[str, tuple[str, str, str | None] | None]] = [("basic", None)]
    if cert_dir is not None:
        cert_key_pem = os.path.join(cert_dir, "cert_key.pem")
        cert_pem = os.path.join(cert_dir, "cert.pem")
        auths_ssl.append(("certificate", (cert_key_pem, cert_pem, None)))

        cert_enc_key_pem = os.path.join(cert_dir, "cert_enc_key.pem")
        if os.path.exists(cert_enc_key_pem):
            auths_ssl.append(("certificate", (cert_enc_key_pem, cert_pem, password)))

    auths_ssl.extend([(a, None) for a in auths])

    wsmans: list[WSMan] = []
    for auth in auths:
        wsman = WSMan(server, username=username, password=password, ssl=False, auth=auth, port=http_port)
        wsmans.append(wsman)

    for auth, cert_info in auths_ssl:
        cert_key_pem: str | None = None
        cert_pem: str | None = None
        cert_key_password: str | None = None
        if cert_info is not None:
            cert_key_pem, cert_pem, cert_key_password = cert_info

        wsman = WSMan(
            server,
            username=username,
            password=password,
            ssl=True,
            auth=auth,
            cert_validation=False,
            certificate_key_pem=cert_key_pem,
            certificate_key_password=cert_key_password,
            certificate_pem=cert_pem,
            port=https_port,
        )
        wsmans.append(wsman)
    yield wsmans


class TestPowerShellFunctional:
    def test_winrs(self, functional_transports: list[WSMan]) -> None:
        for wsman in functional_transports:
            with wsman, WinRS(wsman) as shell:
                process = Process(shell, "echo", ["hi"])
                process.invoke()
                process.signal(SignalCode.CTRL_C)
                assert process.rc == 0
                assert process.stdout == b"hi\r\n"
                assert process.stderr == b""

    def test_psrp(self, functional_transports: list[WSMan]) -> None:
        for wsman in functional_transports:
            with wsman, RunspacePool(wsman) as pool:
                pool.exchange_keys()
                ps = PowerShell(pool)
                ps.add_cmdlet("Get-Item").add_parameter("Path", "C:\\Windows")
                ps.add_statement()

                sec_string = pool.serialize("super secret", ObjectMeta("SS"))
                ps.add_cmdlet("Set-Variable")
                ps.add_parameter("Name", "password")
                ps.add_parameter("Value", sec_string)

                ps.add_statement().add_script(
                    "[System.Runtime.InteropServices.marshal]"
                    + "::PtrToStringAuto([System.Runtime.InteropServices.marshal]"
                    + "::SecureStringToBSTR($password))"
                )
                ps.add_statement().add_cmdlet("ConvertTo-SecureString")
                ps.add_parameter("String", "host secret")
                ps.add_parameter("AsPlainText")
                ps.add_parameter("Force")

                large_string = "hello world " * 3000
                ps.add_statement()
                ps.add_script("$VerbosePreference = 'Continue'; Write-Verbose '%s'" % large_string)

                actual = ps.invoke()

            assert ps.had_errors is False
            assert len(actual) == 3
            assert str(actual[0]) == "C:\\Windows"
            assert actual[1] == "super secret"
            assert actual[2] == "host secret"
            assert str(ps.streams.verbose[0]) == large_string

    def test_psrp_jea(self, functional_transports: list[WSMan]) -> None:
        for wsman in functional_transports:
            with wsman, RunspacePool(wsman, configuration_name="JEARole") as pool:
                ps = PowerShell(pool)
                wsman_path = "WSMan:\\localhost\\Service\\AllowUnencrypted"
                ps.add_cmdlet("Get-Item").add_parameter("Path", wsman_path)
                ps.add_statement()
                ps.add_cmdlet("Set-Item").add_parameters({"Path": wsman_path, "Value": "False"})
                actual = ps.invoke()

            assert ps.had_errors is True
            assert len(actual) == 1
            assert actual[0].property_sets[0].adapted_properties["Value"] == "true"
            assert (
                str(ps.streams.error[0])
                == "The term 'Set-Item' is not recognized as the name of a "
                + "cmdlet, function, script file, or operable program. Check "
                + "the spelling of the name, or if a path was included, "
                + "verify that the path is correct and try again."
            )


# The fetch script reads and outputs the file in chunks of this size.
FETCH_CHUNK_SIZE = 1048576


def _copy_buffer_size(wsman: WSMan) -> int:
    # Client.copy calculates this once the pool is open, opening it can raise the max payload size.
    with RunspacePool(wsman):
        pass
    return int((wsman.max_payload_size - 82) / 4 * 3)


def _file_data(content: str, size: int) -> bytes:
    if content == "text":
        line = b"The quick brown fox jumps over the lazy dog\r\n"
        return (line * (size // len(line) + 1))[:size]
    else:
        return random.Random(size).randbytes(size)


def _round_trip(client: Client, data: bytes, compression: CompressionMethod, tmp_path: pathlib.Path) -> None:
    src = tmp_path / "src.bin"
    src.write_bytes(data)
    dest = tmp_path / "dest.bin"
    remote_path = client.copy(
        str(src), "%%TEMP%%\\pypsrp-%s.bin" % uuid.uuid4(), compression=compression, expand_variables=True
    )
    try:
        client.fetch(remote_path, str(dest), compression=compression)
    finally:
        client.execute_ps("Remove-Item -LiteralPath '%s' -Force" % remote_path.replace("'", "''"))

    actual = dest.read_bytes()
    assert len(actual) == len(data)
    assert hashlib.sha256(actual).hexdigest() == hashlib.sha256(data).hexdigest()


# Each case is (copy buffer multiple, fetch chunk multiple, offset, content, compression), the size is the sum of the
# multiples plus the offset. They cover the paths that matter rather than every combination:
COPY_FETCH_CASES = [
    # Empty files, with forced Deflate the server must still send valid data.
    pytest.param(0, 0, 0, "text", "default", id="empty"),
    pytest.param(0, 0, 0, "text", "deflate", id="empty-deflate"),
    # Raw copy where the last input is a full buffer sent with the hash, or a single byte over it.
    pytest.param(2, 0, 0, "random", "none", id="copy-exact-raw"),
    pytest.param(1, 0, 1, "random", "none", id="copy-plus-one-raw"),
    # The default trial falls back to raw for random data and uses Deflate for text.
    pytest.param(1, 0, 1, "random", "default", id="copy-plus-one-default-random"),
    pytest.param(0, 3, 0, "text", "default", id="large-default-text"),
    # Raw fetch ending on a full chunk, and compressed fetch output that crosses the chunk size.
    pytest.param(0, 1, 0, "random", "default", id="fetch-exact-default-random"),
    pytest.param(0, 1, 1, "random", "deflate", id="fetch-plus-one-deflate-random"),
]


class TestClientFunctional:
    @pytest.mark.parametrize("copy_multiple, fetch_multiple, offset, content, compression", COPY_FETCH_CASES)
    def test_copy_fetch(
        self,
        functional_transports: list[WSMan],
        tmp_path: pathlib.Path,
        copy_multiple: int,
        fetch_multiple: int,
        offset: int,
        content: str,
        compression: CompressionMethod,
    ) -> None:
        # The data paths are the same for every transport, test_copy_fetch_transports covers the transport specific
        # copy buffer size.
        wsman = functional_transports[0]
        with wsman:
            client = Client("")
            client.wsman = wsman

            length = copy_multiple * _copy_buffer_size(wsman) + fetch_multiple * FETCH_CHUNK_SIZE + offset
            _round_trip(client, _file_data(content, length), compression, tmp_path)

    def test_copy_fetch_transports(self, functional_transports: list[WSMan], tmp_path: pathlib.Path) -> None:
        # Message encryption overhead changes the copy buffer size per transport.
        for wsman in functional_transports:
            with wsman:
                client = Client("")
                client.wsman = wsman
                _round_trip(client, _file_data("random", _copy_buffer_size(wsman) + 1), "default", tmp_path)

    def test_fetch_file_open_for_write(self, functional_transports: list[WSMan], tmp_path: pathlib.Path) -> None:
        wsman = functional_transports[0]
        with wsman:
            client = Client("")
            client.wsman = wsman

            data = _file_data("text", 4096)
            src = tmp_path / "src.log"
            src.write_bytes(data)
            dest = tmp_path / "dest.log"
            remote_path = client.copy(str(src), "%%TEMP%%\\pypsrp-%s.log" % uuid.uuid4(), expand_variables=True)
            try:
                # Another process holds the file open for writing, like a log. The handle is only closed when the
                # pool is.
                with RunspacePool(wsman) as writer_pool:
                    writer = PowerShell(writer_pool)
                    writer.add_script(
                        "$fs = [System.IO.File]::Open($args[0], 'Open', 'Write', 'ReadWrite'); 'opened'; "
                        + "Start-Sleep -Seconds 60"
                    ).add_argument(remote_path)
                    writer.begin_invoke()
                    while not writer.output:
                        writer.poll_invoke()

                    with pytest.raises(WinRMError, match="being used by another process"):
                        client.fetch(remote_path, str(dest))

                    client.fetch(remote_path, str(dest), share_mode=FileShare.READ | FileShare.WRITE)
                    writer.stop()

                assert dest.read_bytes() == data
            finally:
                had_errors = client.execute_ps("Remove-Item -LiteralPath '%s' -Force" % remote_path.replace("'", "''"))[
                    2
                ]
                assert not had_errors
