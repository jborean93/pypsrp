import base64
import hashlib
import io
import os
import random
import tempfile
import typing as t
import zlib
from collections import OrderedDict
from unittest.mock import MagicMock

import pytest
from pytest_mock import MockerFixture

from pypsrp.client import Client, FileShare, _FetchWriter, _read_copy_input
from pypsrp.exceptions import WinRMError
from pypsrp.powershell import PSDataStreams
from pypsrp.wsman import WSMan


class TestClient:
    def _get_client(self, wsman: WSMan) -> Client:
        # the connection object was already created as part of test fixture
        # we need to apply it to the Client object and set the values so the
        # test will work with existing responses
        client = Client("")
        client.wsman = wsman
        return client

    @pytest.mark.parametrize("wsman_conn", [[True, "test_client_copy_file"]], indirect=True)
    def test_client_copy_file(self, wsman_conn: WSMan) -> None:
        client = self._get_client(wsman_conn)
        test_string = b"abcdefghijklmnopqrstuvwxyz"

        temp_file, path = tempfile.mkstemp()
        try:
            os.write(temp_file, test_string)
            actual = client.copy(path, "test_file")

            # run it a 2nd time to ensure it doesn't fail
            actual = client.copy(path, actual)
        finally:
            os.close(temp_file)
            os.remove(path)

        try:
            # verify the returned object is the full path
            assert actual.startswith("C:\\Users\\")

            actual_content = client.execute_cmd("powershell.exe Get-Content %s" % actual)[0].strip()
            assert actual_content == test_string.decode()
        finally:
            client.execute_cmd("powershell Remove-Item -Path '%s'" % actual)

    @pytest.mark.parametrize("wsman_conn", [[True, "test_client_copy_file_empty"]], indirect=True)
    def test_client_copy_file_empty(self, wsman_conn: WSMan) -> None:
        client = self._get_client(wsman_conn)

        temp_file, path = tempfile.mkstemp()
        try:
            actual = client.copy(path, "test_file")
        finally:
            os.close(temp_file)
            os.remove(path)

        try:
            # verify the returned object is the full path
            assert actual.startswith("C:\\Users\\")

            actual_content = client.execute_cmd("powershell.exe Get-Content %s" % actual)[0].strip()
            assert actual_content == ""
        finally:
            client.execute_cmd("powershell Remove-Item -Path '%s'" % actual)

    @pytest.mark.parametrize(
        "wsman_conn",
        # checks as to whether the correct number of calls
        # were sent and the remote requirements are too
        # variable to trust reliable
        [[False, "test_client_copy_file_really_large"]],
        indirect=True,
    )
    def test_client_copy_file_really_large(
        self, wsman_conn: WSMan, monkeypatch: pytest.MonkeyPatch, mocker: MockerFixture
    ) -> None:
        # in a mocked context the calculated size differs on a few variables
        # we will mock out that call and return the ones used in our existing
        # responses
        mock_calc = mocker.MagicMock()
        mock_calc.return_value = 113955
        monkeypatch.setattr(WSMan, "_calc_envelope_size", mock_calc)

        client = self._get_client(wsman_conn)

        test_string = b"abcdefghijklmnopqrstuvwxyz" * 20000

        temp_file, path = tempfile.mkstemp()
        try:
            os.write(temp_file, test_string)
            actual = client.copy(path, "test_file", compression="none")
        finally:
            os.close(temp_file)
            os.remove(path)

        # verify the returned object is the full path
        assert actual == "C:\\Users\\vagrant\\Documents\\test_file"

    # Copies that the client compresses aren't recorded here as the Deflate output differs between zlib builds, like
    # the zlib-ng used by Python 3.14+ on Windows, they are covered by test_integration.py instead.

    @pytest.mark.parametrize("compression", ["", "gzip", "Deflate"])
    def test_client_copy_invalid_compression(self, compression: str) -> None:
        with pytest.raises(ValueError, match="Invalid compression '%s'" % compression):
            Client("").copy("src", "dest", compression=t.cast(t.Any, compression))

    @pytest.mark.parametrize("compression", ["", "gzip", "Deflate"])
    def test_client_fetch_invalid_compression(self, compression: str) -> None:
        with pytest.raises(ValueError, match="Invalid compression '%s'" % compression):
            Client("").fetch("src", "dest", compression=t.cast(t.Any, compression))

    @pytest.mark.parametrize("share_mode", [8, 16, -1, FileShare.READ | 8])
    def test_client_fetch_invalid_share_mode(self, share_mode: int) -> None:
        with pytest.raises(ValueError, match="Invalid share_mode"):
            Client("").fetch("src", "dest", share_mode=t.cast(FileShare, share_mode))

    @pytest.mark.parametrize("wsman_conn", [[True, "test_client_copy_file_failure"]], indirect=True)
    def test_client_copy_file_failure(
        self, wsman_conn: WSMan, monkeypatch: pytest.MonkeyPatch, mocker: MockerFixture
    ) -> None:
        # set to a hash that is not the actual to verify the script will
        # fail in a hash mismatch scenario
        mock_hash = mocker.MagicMock()
        mock_hash.return_value.hexdigest.return_value = (
            "c3499c2729730a7f807efb8676a92dcb6f8a3f8fc3499c2729730a7f807efb86"
        )
        monkeypatch.setattr(hashlib, "sha256", mock_hash)

        client = self._get_client(wsman_conn)
        test_string = b"abcdefghijklmnopqrstuvwxyz"

        temp_file, path = tempfile.mkstemp()
        try:
            os.write(temp_file, test_string)
            with pytest.raises(WinRMError) as err:
                client.copy(path, "test_file")
            expected_err = (
                "Failed to copy file: Transport failure, hash mismatch\r\n"
                "Actual: 71c480df93d6ae2f1efad1447c66c9525e316218cf51fc8d9ed832f2daf18b73\r\n"
                "Expected: c3499c2729730a7f807efb8676a92dcb6f8a3f8fc3499c2729730a7f807efb86"
            )
            assert expected_err in str(err.value)
        finally:
            os.close(temp_file)
            os.remove(path)

    @pytest.mark.parametrize(
        "wsman_conn",
        # Requires a specially crafted response to be returned
        [[False, "test_client_copy_file_warning"]],
        indirect=True,
    )
    def test_client_copy_file_warning(self, wsman_conn: WSMan) -> None:
        client = self._get_client(wsman_conn)
        test_string = b"abcdefghijklmnopqrstuvwxyz"

        temp_file, path = tempfile.mkstemp()
        try:
            os.write(temp_file, test_string)
            with pytest.warns(
                Warning,
                match=(
                    "Failed to disable MaximumAllowedMemory input size: "
                    + "You cannot call a method on a null-valued expression"
                ),
            ):
                actual = client.copy(path, "test_file")
            client.execute_cmd("powershell Remove-Item -Path '%s'" % actual)
        finally:
            os.close(temp_file)
            os.remove(path)

    @pytest.mark.parametrize(
        "wsman_conn",
        # Tested against a specific user name
        [[False, "test_client_copy_expand_vars"]],
        indirect=True,
    )
    def test_client_copy_expand_vars(self, wsman_conn: WSMan) -> None:
        client = self._get_client(wsman_conn)
        test_string = b"abcdefghijklmnopqrstuvwxyz"

        temp_file, path = tempfile.mkstemp()
        try:
            os.write(temp_file, test_string)
            actual = client.copy(path, "%TEMP%\\test_file", expand_variables=True)

            # run it a 2nd time to ensure it doesn't fail
            actual = client.copy(path, actual)
        finally:
            os.close(temp_file)
            os.remove(path)

        try:
            # verify the returned object is the full path
            assert actual == "C:\\Users\\vagrant\\AppData\\Local\\Temp\\test_file"

            actual_content = client.execute_cmd("powershell.exe Get-Content %s" % actual)[0].strip()
            assert actual_content == test_string.decode()
        finally:
            client.execute_cmd("powershell Remove-Item -Path '%s'" % actual)

    @pytest.mark.parametrize("wsman_conn", [[True, "test_client_execute_cmd"]], indirect=True)
    def test_client_execute_cmd(self, wsman_conn: WSMan) -> None:
        client = self._get_client(wsman_conn)
        actual = client.execute_cmd("dir")
        actual_args = client.execute_cmd("echo abc")

        assert "Volume in drive C" in actual[0]
        assert actual[1] == ""
        assert actual[2] == 0

        assert actual_args[0] == "abc\r\n"
        assert actual_args[1] == ""
        assert actual_args[2] == 0

    @pytest.mark.parametrize("wsman_conn", [[True, "test_client_execute_cmd_environment"]], indirect=True)
    def test_client_execute_cmd_environment(self, wsman_conn: WSMan) -> None:
        client = self._get_client(wsman_conn)

        env = OrderedDict(
            [
                ("string", "string value"),
                ("int", 1234),
                ("bool", True),
                ("double_quote", 'double " quote'),
                ("single_quote", "single ' quote"),
                ("hyphen - var", "abc @ 123"),
            ]
        )
        actual = client.execute_cmd(
            "set",
            environment=env,  # pyright: ignore[reportArgumentType] # Non-str values are stringified at runtime
        )
        actual_environment = actual[0].splitlines()
        for env_key, env_value in env.items():
            actual_env = next((e for e in actual_environment if e.startswith(env_key)), None)
            assert actual_env is not None
            assert actual_env == "%s=%s" % (env_key, env_value)

    @pytest.mark.parametrize("wsman_conn", [[True, "test_client_execute_ps"]], indirect=True)
    def test_client_execute_ps(self, wsman_conn: WSMan) -> None:
        client = self._get_client(wsman_conn)

        expected_stdout = (
            "winrm\nRunning\n\nStatus   Name               "
            "DisplayName                           \n------"
            "   ----               -----------             "
            "              \nRunning  winrm              Wi"
            "ndows Remote Management (WS-Manag...\n\n"
        )
        actual = client.execute_ps("$serv = Get-Service -Name winrm; $serv.Name; $serv.Status; $serv")
        assert actual[0] == expected_stdout
        assert isinstance(actual[1], PSDataStreams)
        assert actual[2] is False

    @pytest.mark.parametrize("wsman_conn", [[True, "test_client_execute_ps_environment"]], indirect=True)
    def test_client_execute_ps_environment(self, wsman_conn: WSMan) -> None:
        client = self._get_client(wsman_conn)

        env = OrderedDict(
            [
                ("string", "string value"),
                ("int", 1234),
                ("bool", True),
                ("double_quote", 'double " quote'),
                ("single_quote", "single ' quote"),
                ("hyphen - var", "abc @ 123"),
                ('_-(){}[]<>*+-/\\?"!@#$%^&|;:i,.`~0', '_-(){}[]<>*+-/\\?"!@#$%^&|;:i,.`~0'),
            ]
        )
        actual = client.execute_ps(
            "cmd.exe /c set",
            environment=env,  # pyright: ignore[reportArgumentType] # Non-str values are stringified at runtime
        )
        actual_environment = actual[0].splitlines()
        for env_key, env_value in env.items():
            actual_env = next((e for e in actual_environment if e.startswith(env_key)), None)
            assert actual_env is not None
            assert actual_env == "%s=%s" % (env_key, env_value)

    @pytest.mark.parametrize("wsman_conn", [[True, "test_client_execute_ps_failure"]], indirect=True)
    def test_client_execute_ps_failure(self, wsman_conn: WSMan) -> None:
        client = self._get_client(wsman_conn)

        actual = client.execute_ps("Get-ServiceTypo -Name winrm")

        assert actual[0] == ""
        assert len(actual[1].error) == 1
        assert (
            str(actual[1].error[0])
            == "The term 'Get-ServiceTypo' is not recognized as the name of a "
            + "cmdlet, function, script file, or operable program. Check the "
            + "spelling of the name, or if a path was included, verify that "
            + "the path is correct and try again."
        )
        assert actual[2] is True

    @pytest.mark.parametrize(
        "wsman_conn",
        # means we don't need to create files on the
        # remote side
        [[False, "test_client_fetch_file"]],
        indirect=True,
    )
    def test_client_fetch_file(self, wsman_conn: WSMan) -> None:
        client = self._get_client(wsman_conn)

        # file was created with
        # Set-Content -Path C:\temp\file.txt -Value ("abc`r`n" * 50000)

        temp_file, path = tempfile.mkstemp()
        os.close(temp_file)
        os.remove(path)
        try:
            client.fetch("C:\\temp\\file.txt", path)
            expected_hash = b"\x70\xe3\xbe\xa8\xcd\xb0\xd0\xc8\x83\xbc\xcf\xf5\x22\x89\x33\xd9\x33\xb8\x8a\x80"
            hash = hashlib.sha1()
            with open(path, "rb") as temp_file:
                while True:
                    data = temp_file.read(65536)
                    if not data:
                        break
                    hash.update(data)
            actual_hash = hash.digest()
            assert actual_hash == expected_hash
        finally:
            if os.path.exists(path):
                os.remove(path)

    @pytest.mark.parametrize(
        "wsman_conn",
        # file was created with
        # Set-Content -Path C:\temp\file.txt -Value ("abc`r`n" * 50000)
        [[False, "test_client_fetch_file_no_compression"]],
        indirect=True,
    )
    def test_client_fetch_file_no_compression(self, wsman_conn: WSMan) -> None:
        client = self._get_client(wsman_conn)

        temp_file, path = tempfile.mkstemp()
        os.close(temp_file)
        os.remove(path)
        try:
            client.fetch("C:\\temp\\file.txt", path, compression="none")
            with open(path, "rb") as fd:
                assert fd.read() == b"abc\r\n" * 50000 + b"\r\n"
        finally:
            if os.path.exists(path):
                os.remove(path)

    @pytest.mark.parametrize(
        "wsman_conn",
        # file was created with
        # Set-Content -Path C:\temp\small.txt -Value "abc"
        [[False, "test_client_fetch_file_deflate"]],
        indirect=True,
    )
    def test_client_fetch_file_deflate(self, wsman_conn: WSMan) -> None:
        # The default would send this uncompressed as Deflate makes it bigger.
        client = self._get_client(wsman_conn)

        temp_file, path = tempfile.mkstemp()
        os.close(temp_file)
        os.remove(path)
        try:
            client.fetch("C:\\temp\\small.txt", path, compression="deflate")
            with open(path, "rb") as fd:
                assert fd.read() == b"abc\r\n"
        finally:
            if os.path.exists(path):
                os.remove(path)

    @pytest.mark.parametrize(
        "wsman_conn",
        # file was created with
        # Set-Content -Path C:\temp\empty.txt -Value $null -NoNewline
        [[False, "test_client_fetch_file_empty"]],
        indirect=True,
    )
    def test_client_fetch_file_empty(self, wsman_conn: WSMan) -> None:
        client = self._get_client(wsman_conn)

        temp_file, path = tempfile.mkstemp()
        os.close(temp_file)
        os.remove(path)
        try:
            client.fetch("C:\\temp\\empty.txt", path)
            with open(path, "rb") as temp_file:
                assert temp_file.read() == b""
        finally:
            if os.path.exists(path):
                os.remove(path)

    @pytest.mark.parametrize("wsman_conn", [[True, "test_client_fetch_file_fail_dir"]], indirect=True)
    def test_client_fetch_file_fail_dir(self, wsman_conn: WSMan) -> None:
        client = self._get_client(wsman_conn)
        with pytest.raises(WinRMError) as err:
            client.fetch("C:\\Windows", "")
        assert (
            str(err.value)
            == "Failed to fetch file C:\\Windows: The path at 'C:\\Windows' is a directory, src must be a file"
        )

    @pytest.mark.parametrize("wsman_conn", [[True, "test_client_fetch_file_fail_missing"]], indirect=True)
    def test_client_fetch_file_fail_missing(self, wsman_conn: WSMan) -> None:
        client = self._get_client(wsman_conn)
        with pytest.raises(WinRMError) as err:
            client.fetch("C:\\fakefile.txt", "")
        assert str(err.value) == "Failed to fetch file C:\\fakefile.txt: The path at 'C:\\fakefile.txt' does not exist"

    @pytest.mark.parametrize(
        "wsman_conn",
        # use existing responses so I don't need to create
        # the file
        [[False, "test_client_fetch_file_hash_mismatch"]],
        indirect=True,
    )
    def test_client_fetch_file_hash_mismatch(
        self, wsman_conn: WSMan, monkeypatch: pytest.MonkeyPatch, mocker: MockerFixture
    ) -> None:
        # set to a hash that is not the actual to verify the script will
        # fail in a hash mismatch scenario
        mock_hash = mocker.MagicMock()
        mock_hash.return_value.hexdigest.return_value = "c3499c2729730a7f807efb8676a92dcb6f8a3f8f"
        monkeypatch.setattr(hashlib, "sha256", mock_hash)

        # file was created with
        # Set-Content -Path C:\temp\file.txt -Value ("abc`r`n" * 5)
        client = self._get_client(wsman_conn)
        with pytest.raises(WinRMError) as err:
            client.fetch("C:\\temp\\file.txt", "")
        assert (
            str(err.value)
            == "Failed to fetch file C:\\temp\\file.txt, hash mismatch\n"
            + "Source: 607176964eec19c20931c6531c98404ed906b843e19aa5cf33426c1847e08c8f\n"
            + "Fetched: c3499c2729730a7f807efb8676a92dcb6f8a3f8f"
        )

    @pytest.mark.parametrize(
        "wsman_conn",
        # means we don't need to create files on the
        # remote side
        [[False, "test_client_fetch_file_expand_vars"]],
        indirect=True,
    )
    def test_client_fetch_file_expand_vars(self, wsman_conn: WSMan) -> None:
        client = self._get_client(wsman_conn)

        # file was created with
        # Set-Content -Path "$env:TEMP\file.txt" -Value ("abc`r`n")

        temp_file, path = tempfile.mkstemp()
        os.close(temp_file)
        os.remove(path)
        try:
            client.fetch("%TEMP%\\file.txt", path, expand_variables=True)
            expected_hash = b"\x22\xc1\xa7\x8e\xc5\xad\xa1\xcd\x2f\x36\x65\xb5\x8b\x30\x49\x9e\x51\xa3\xb0\x29"

            hash = hashlib.sha1()
            with open(path, "rb") as temp_file:
                while True:
                    data = temp_file.read(65536)
                    if not data:
                        break
                    hash.update(data)
            actual_hash = hash.digest()
            assert actual_hash == expected_hash
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_sanitise_clixml_with_error(self) -> None:
        clixml_path = os.path.join(os.path.dirname(__file__), "data", "test_sanitise_clixml_with_error.xml")
        with open(clixml_path) as fd:
            clixml = fd.read()

        expected = (
            "fake : The term 'fake' is not recognized as the name of a cmdlet, function, script file, or operable program. Check \r\n"
            "the spelling of the name, or if a path was included, verify that the path is correct and try again.\r\n"
            "At line:1 char:1\r\n"
            "+ fake cmdlet\r\n"
            "+ ~~~~\r\n"
            "    + CategoryInfo          : ObjectNotFound: (fake:String) [], CommandNotFoundException\r\n"
            "    + FullyQualifiedErrorId : CommandNotFoundException\r\n"
            " \r\n"
        )

        actual = Client.sanitise_clixml(clixml)
        assert actual == expected

    def test_sanitise_clixml_with_no_errors(self) -> None:
        clixml_path = os.path.join(os.path.dirname(__file__), "data", "test_sanitise_clixml_with_no_errors.xml")
        with open(clixml_path) as fd:
            clixml = fd.read()

        expected = ""

        actual = Client.sanitise_clixml(clixml)
        assert actual == expected

    def test_sanitise_clixml_not_clixml(self) -> None:
        clixml = "stderr line"
        expected = clixml

        actual = Client.sanitise_clixml(clixml)
        assert actual == expected


def _decode_copy_input(inputs: list[list[str]], compressed: bool) -> tuple[bytes, str]:
    values = [v for batch in inputs for v in batch]
    data = b"".join(base64.b64decode(v) for v in values[:-1])
    if compressed:
        data = zlib.decompress(data, -15)
    return data, base64.b64decode(values[-1]).decode()


@pytest.mark.parametrize("size", [0, 1, 99, 100, 101, 200, 201, 1000])
@pytest.mark.parametrize("content", ["text", "random"])
@pytest.mark.parametrize("compress", [False, True])
def test_read_copy_input(size: int, content: str, compress: bool) -> None:
    buffer_size = 100
    data = (b"abc" * size)[:size] if content == "text" else random.Random(size).randbytes(size)
    src = io.BytesIO(data)
    first_block = src.read(buffer_size)
    first_output = first_block
    compressor = None
    if compress:
        compressor = zlib.compressobj(6, zlib.DEFLATED, -15)
        first_output = compressor.compress(first_block) + compressor.flush(zlib.Z_SYNC_FLUSH)

    inputs = list(_read_copy_input(src, first_block, first_output, buffer_size, compressor))

    # Every data input fits in the buffer, only the last one is partial, and it is sent with the hash.
    chunks = [len(base64.b64decode(batch[0])) for batch in inputs]
    assert all(c == buffer_size for c in chunks[:-1])
    assert 0 < chunks[-1] <= buffer_size or (chunks == [0] and not data and not compress)
    assert all(len(batch) == 1 for batch in inputs[:-1])
    assert len(inputs[-1]) == 2

    actual, actual_hash = _decode_copy_input(inputs, compress)
    assert actual == data
    assert actual_hash == hashlib.sha256(data).hexdigest()


def test_fetch_writer_bounds_inflate() -> None:
    data = b"\x00" * (5 * 1048576)
    compressor = zlib.compressobj(9, zlib.DEFLATED, -15)
    compressed = compressor.compress(data) + compressor.flush()

    writes: list[bytes] = []
    file = MagicMock()
    file.write.side_effect = writes.append
    writer = _FetchWriter(file, "src")
    output: list[t.Any] = ["deflate", base64.b64encode(compressed).decode(), "hash"]
    writer.write_output(output)
    writer.finish()

    assert output == ["hash"]
    assert max(len(w) for w in writes) <= 1048576
    assert b"".join(writes) == data
    assert writer.sha256.hexdigest() == hashlib.sha256(data).hexdigest()


def test_fetch_writer_raw_streamed() -> None:
    file = io.BytesIO()
    writer = _FetchWriter(t.cast(t.BinaryIO, file), "src")
    output: list[t.Any] = ["raw", base64.b64encode(b"abc").decode()]
    writer.write_output(output)
    assert file.getvalue() == b""  # The last output is kept back, it could be the hash.

    output.extend([base64.b64encode(b"def").decode(), "hash"])
    writer.write_output(output)
    writer.finish()
    assert file.getvalue() == b"abcdef"
    assert output == ["hash"]


def test_fetch_writer_incomplete_deflate() -> None:
    compressor = zlib.compressobj(6, zlib.DEFLATED, -15)
    compressed = compressor.compress(b"abc" * 100) + compressor.flush(zlib.Z_SYNC_FLUSH)

    writer = _FetchWriter(t.cast(t.BinaryIO, io.BytesIO()), "src")
    writer.write_output(["deflate", base64.b64encode(compressed).decode(), "hash"])
    with pytest.raises(WinRMError, match="compressed data was incomplete"):
        writer.finish()


def test_fetch_writer_unknown_format() -> None:
    writer = _FetchWriter(t.cast(t.BinaryIO, io.BytesIO()), "src")
    with pytest.raises(WinRMError, match="unknown data format"):
        writer.write_output(["gzip", "hash"])
