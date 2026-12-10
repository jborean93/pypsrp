import typing as t

import pytest

from pypsrp.encryption import WinRMEncryption
from pypsrp.exceptions import WinRMError


class WrapIOVResult(t.NamedTuple):
    buffers: t.Any


class WrapResult(t.NamedTuple):
    data: t.Any


class MockAuth:
    def __init__(self, padding: bool = False) -> None:
        self.padding = padding

    def wrap_winrm(self, data: bytes) -> tuple[bytes, bytes, int]:
        return b"reallylongheader", data + b"-encrypted", 1 if self.padding else 0

    def unwrap_winrm(self, _header: bytes, data: bytes) -> bytes:
        return data[: len(data) - 10]


class TestWinRMEncryption:
    def test_wrap_small_spnego(self) -> None:
        plaintext = b"plaintext"
        encryption = WinRMEncryption(MockAuth(), WinRMEncryption.SPNEGO)
        expected = (
            b"--Encrypted Boundary\r\n\tContent-Type: application"
            b"/HTTP-SPNEGO-session-encrypted\r\n\tOriginalContent: "
            b"type=application/soap+xml;charset=UTF-8;Length=9\r\n"
            b"--Encrypted Boundary\r\n\tContent-Type: application/"
            b"octet-stream\r\n\x10\x00\x00\x00reallylongheaderplaintext-"
            b"encrypted--Encrypted Boundary--\r\n"
        )
        actual_type, actual = encryption.wrap_message(plaintext)

        assert "multipart/encrypted" == actual_type
        assert expected == actual

    def test_wrap_spnego_padded(self) -> None:
        plaintext = b"plaintext"
        encryption = WinRMEncryption(MockAuth(padding=True), WinRMEncryption.SPNEGO)
        expected = (
            b"--Encrypted Boundary\r\n\tContent-Type: application"
            b"/HTTP-SPNEGO-session-encrypted\r\n\tOriginalContent: "
            b"type=application/soap+xml;charset=UTF-8;Length=10\r\n"
            b"--Encrypted Boundary\r\n\tContent-Type: application/"
            b"octet-stream\r\n\x10\x00\x00\x00reallylongheaderplaintext-"
            b"encrypted--Encrypted Boundary--\r\n"
        )
        actual_type, actual = encryption.wrap_message(plaintext)

        assert "multipart/encrypted" == actual_type
        assert expected == actual

    def test_wrap_small_kerberos(self) -> None:
        plaintext = b"plaintext"
        encryption = WinRMEncryption(MockAuth(), WinRMEncryption.KERBEROS)
        expected = (
            b"--Encrypted Boundary\r\n\tContent-Type: application"
            b"/HTTP-Kerberos-session-encrypted\r\n\tOriginalContent: "
            b"type=application/soap+xml;charset=UTF-8;Length=9\r\n"
            b"--Encrypted Boundary\r\n\tContent-Type: application/"
            b"octet-stream\r\n\x10\x00\x00\x00reallylongheaderplaintext-"
            b"encrypted--Encrypted Boundary--\r\n"
        )
        actual_type, actual = encryption.wrap_message(plaintext)

        assert "multipart/encrypted" == actual_type
        assert expected == actual

    def test_wrap_small_credsp(self) -> None:
        plaintext = b"plaintext"
        encryption = WinRMEncryption(MockAuth(), WinRMEncryption.CREDSSP)
        expected = (
            b"--Encrypted Boundary\r\n\tContent-Type: application"
            b"/HTTP-CredSSP-session-encrypted\r\n\tOriginalContent: "
            b"type=application/soap+xml;charset=UTF-8;Length=9\r\n"
            b"--Encrypted Boundary\r\n\tContent-Type: application/"
            b"octet-stream\r\n\x10\x00\x00\x00reallylongheaderplaintext-"
            b"encrypted--Encrypted Boundary--\r\n"
        )
        actual_type, actual = encryption.wrap_message(plaintext)

        assert "multipart/encrypted" == actual_type
        assert expected == actual

    def test_wrap_large_spnego(self) -> None:
        plaintext = b"a" * 20000
        encryption = WinRMEncryption(MockAuth(), WinRMEncryption.SPNEGO)
        expected = (
            b"--Encrypted Boundary\r\n\tContent-Type: application"
            + b"/HTTP-SPNEGO-session-encrypted\r\n\tOriginalContent: "
            + b"type=application/soap+xml;charset=UTF-8;Length=20000"
            + b"\r\n--Encrypted Boundary\r\n\tContent-Type: application"
            + b"/octet-stream\r\n\x10\x00\x00\x00reallylongheader"
            + plaintext
            + b"-encrypted--Encrypted Boundary--\r\n"
        )
        actual_type, actual = encryption.wrap_message(plaintext)

        assert "multipart/encrypted" == actual_type
        assert expected == actual

    def test_wrap_large_kerberos(self) -> None:
        plaintext = b"a" * 20000
        encryption = WinRMEncryption(MockAuth(), WinRMEncryption.KERBEROS)
        expected = (
            b"--Encrypted Boundary\r\n\tContent-Type: application"
            + b"/HTTP-Kerberos-session-encrypted\r\n\tOriginalContent: "
            + b"type=application/soap+xml;charset=UTF-8;Length=20000"
            + b"\r\n--Encrypted Boundary\r\n\tContent-Type: application"
            + b"/octet-stream\r\n\x10\x00\x00\x00reallylongheader"
            + plaintext
            + b"-encrypted--Encrypted Boundary--\r\n"
        )
        actual_type, actual = encryption.wrap_message(plaintext)

        assert "multipart/encrypted" == actual_type
        assert expected == actual

    def test_wrap_large_credsp(self) -> None:
        plaintext = b"a" * 20000
        encryption = WinRMEncryption(MockAuth(), WinRMEncryption.CREDSSP)
        expected = (
            b"--Encrypted Boundary\r\n\tContent-Type: application"
            + b"/HTTP-CredSSP-session-encrypted\r\n\tOriginalContent: "
            + b"type=application/soap+xml;charset=UTF-8;Length=16384"
            + b"\r\n--Encrypted Boundary\r\n\tContent-Type: application"
            + b"/octet-stream\r\n\x10\x00\x00\x00reallylongheader"
            + b"a" * 16384
            + b"-encrypted--Encrypted Boundary\r\n\tContent-Type: "
            + b"application/HTTP-CredSSP-session-encrypted\r\n"
            + b"\tOriginalContent: type=application/soap+xml;"
            + b"charset=UTF-8;Length=3616\r\n--Encrypted Boundary\r\n"
            + b"\tContent-Type: application/octet-stream\r\n"
            + b"\x10\x00\x00\x00reallylongheader"
            + b"a" * 3616
            + b"-encrypted--Encrypted Boundary--\r\n"
        )
        actual_type, actual = encryption.wrap_message(plaintext)

        assert "multipart/x-multi-encrypted" == actual_type
        assert expected == actual

    def test_unwrap_small_spnego(self) -> None:
        expected = b"plaintext"
        encryption = WinRMEncryption(MockAuth(), WinRMEncryption.SPNEGO)
        bwrapped = (
            b"--Encrypted Boundary\r\n\tContent-Type: application"
            b"/HTTP-SPNEGO-session-encrypted\r\n\tOriginalContent: "
            b"type=application/soap+xml;charset=UTF-8;Length=9\r\n"
            b"--Encrypted Boundary\r\n\tContent-Type: application/"
            b"octet-stream\r\n\x10\x00\x00\x00reallylongheaderplaintext-"
            b"encrypted--Encrypted Boundary--\r\n"
        )
        actual = encryption.unwrap_message(bwrapped, "Encrypted Boundary")
        assert expected == actual

    def test_unwrap_small_spnego_without_end_hyphens(self) -> None:
        expected = b"plaintext"
        encryption = WinRMEncryption(MockAuth(), WinRMEncryption.SPNEGO)
        bwrapped = (
            b"--Encrypted Boundary\r\n\tContent-Type: application"
            b"/HTTP-SPNEGO-session-encrypted\r\n\tOriginalContent: "
            b"type=application/soap+xml;charset=UTF-8;Length=9\r\n"
            b"--Encrypted Boundary\r\n\tContent-Type: application/"
            b"octet-stream\r\n\x10\x00\x00\x00reallylongheaderplaintext-"
            b"encrypted--Encrypted Boundary\r\n"
        )
        actual = encryption.unwrap_message(bwrapped, "Encrypted Boundary")
        assert expected == actual

    def test_unwrap_small_kerberos(self) -> None:
        expected = b"plaintext"
        encryption = WinRMEncryption(MockAuth(), WinRMEncryption.KERBEROS)

        # The spaces after -- on each boundary is on purpose, some MS implementations do this.
        bwrapped = (
            b"-- Encrypted Boundary\r\n\tContent-Type: application"
            b"/HTTP-Kerberos-session-encrypted\r\n\tOriginalContent: "
            b"type=application/soap+xml;charset=UTF-8;Length=9\r\n"
            b"-- Encrypted Boundary\r\n\tContent-Type: application/"
            b"octet-stream\r\n\x10\x00\x00\x00reallylongheaderplaintext-"
            b"encrypted-- Encrypted Boundary--\r\n"
        )
        actual = encryption.unwrap_message(bwrapped, "Encrypted Boundary")
        assert expected == actual

    def test_unwrap_small_credsp(self) -> None:
        expected = b"plaintext"
        encryption = WinRMEncryption(MockAuth(), WinRMEncryption.CREDSSP)
        bwrapped = (
            b"--Encrypted Boundary2\r\n\tContent-Type: application"
            b"/HTTP-CredSSP-session-encrypted\r\n\tOriginalContent: "
            b"type=application/soap+xml;charset=UTF-8;Length=9\r\n"
            b"--Encrypted Boundary2\r\n\tContent-Type: application/"
            b"octet-stream\r\n\x10\x00\x00\x00reallylongheaderplaintext-encrypted"
            b"--Encrypted Boundary2--\r\n"
        )
        actual = encryption.unwrap_message(bwrapped, "Encrypted Boundary2")

        assert expected == actual

    def test_unwrap_large_spnego(self) -> None:
        expected = b"a" * 20000
        encryption = WinRMEncryption(MockAuth(), WinRMEncryption.SPNEGO)
        bwrapped = (
            b"--Encrypted Boundary\r\n\tContent-Type: application"
            + b"/HTTP-SPNEGO-session-encrypted\r\n\tOriginalContent: "
            + b"type=application/soap+xml;charset=UTF-8;Length=20000"
            + b"\r\n--Encrypted Boundary\r\n\tContent-Type: application"
            + b"/octet-stream\r\n\x10\x00\x00\x00reallylongheader"
            + expected
            + b"-encrypted--Encrypted Boundary--\r\n"
        )
        actual = encryption.unwrap_message(bwrapped, "Encrypted Boundary")

        assert expected == actual

    def test_unwrap_large_kerberos(self) -> None:
        expected = b"a" * 20000
        encryption = WinRMEncryption(MockAuth(), WinRMEncryption.KERBEROS)
        bwrapped = (
            b"--Encrypted Boundary\r\n\tContent-Type: application"
            + b"/HTTP-Kerberos-session-encrypted\r\n\tOriginalContent: "
            + b"type=application/soap+xml;charset=UTF-8;Length=20000"
            + b"\r\n--Encrypted Boundary\r\n\tContent-Type: application"
            + b"/octet-stream\r\n\x10\x00\x00\x00reallylongheader"
            + expected
            + b"-encrypted--Encrypted Boundary--\r\n"
        )
        actual = encryption.unwrap_message(bwrapped, "Encrypted Boundary")

        assert expected == actual

    def test_unwrap_large_credsp(self) -> None:
        expected = b"a" * 20000
        encryption = WinRMEncryption(MockAuth(), WinRMEncryption.CREDSSP)
        bwrapped = (
            b"--Encrypted Boundary\r\n\tContent-Type: application"
            + b"/HTTP-CredSSP-session-encrypted\r\n\tOriginalContent: "
            + b"type=application/soap+xml;charset=UTF-8;Length=16384"
            + b"\r\n--Encrypted Boundary\r\n\tContent-Type: application"
            + b"/octet-stream\r\n\x10\x00\x00\x00reallylongheader"
            + b"a" * 16384
            + b"-encrypted--Encrypted Boundary\r\n\tContent-Type: "
            + b"application/HTTP-CredSSP-session-encrypted\r\n"
            + b"\tOriginalContent: type=application/soap+xml;"
            + b"charset=UTF-8;Length=3616\r\n--Encrypted Boundary\r\n"
            + b"\tContent-Type: application/octet-stream\r\n"
            + b"\x10\x00\x00\x00reallylongheader"
            + b"a" * 3616
            + b"-encrypted--Encrypted Boundary--\r\n"
        )
        actual = encryption.unwrap_message(bwrapped, "Encrypted Boundary")

        assert expected == actual

    def test_unwrap_length_mismatch(self) -> None:
        encryption = WinRMEncryption(MockAuth(), WinRMEncryption.SPNEGO)
        bwrapped = (
            b"--Encrypted Boundary\r\n\tContent-Type: application"
            b"/HTTP-SPNEGO-session-encrypted\r\n\tOriginalContent: "
            b"type=application/soap+xml;charset=UTF-8;Length=9\r\n"
            b"--Encrypted Boundary\r\n\tContent-Type: application/"
            b"octet-stream\r\n\x10\x00\x00\x00reallylongheaderplain-"
            b"encrypted--Encrypted Boundary--\r\n"
        )

        with pytest.raises(WinRMError) as err:
            encryption.unwrap_message(bwrapped, "Encrypted Boundary")

        assert (
            str(err.value)
            == "The encrypted length from the server does not match the "
            + "expected length, decryption failed, actual: 5 != expected: 9"
        )

    @pytest.mark.parametrize(
        "protocol, size",
        [
            (WinRMEncryption.SPNEGO, 0),
            (WinRMEncryption.SPNEGO, 512000),
            (WinRMEncryption.KERBEROS, 512000),
            (WinRMEncryption.CREDSSP, 1),
            (WinRMEncryption.CREDSSP, 16384),
            (WinRMEncryption.CREDSSP, 16385),
            (WinRMEncryption.CREDSSP, 153600),
            (WinRMEncryption.CREDSSP, 512000),
        ],
    )
    def test_max_overhead_covers_wrap(self, protocol: str, size: int) -> None:
        encryption = WinRMEncryption(MockAuth(padding=True), protocol)
        _, actual = encryption.wrap_message(b"a" * size)

        max_overhead = WinRMEncryption.max_overhead(protocol, size)
        assert len(actual) - size <= max_overhead

    def test_max_overhead_credssp_per_chunk(self) -> None:
        single = WinRMEncryption.max_overhead(WinRMEncryption.CREDSSP, 16384)
        multiple = WinRMEncryption.max_overhead(WinRMEncryption.CREDSSP, 16384 * 32)
        spnego = WinRMEncryption.max_overhead(WinRMEncryption.SPNEGO, 16384 * 32)

        # Each 16KiB chunk is wrapped separately with CredSSP
        assert multiple > single * 20
        assert spnego < single * 2
