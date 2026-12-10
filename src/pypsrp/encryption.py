import logging
import re
import struct
import typing as t

from pypsrp.exceptions import WinRMError

log = logging.getLogger(__name__)


class WinRMEncryption:
    SIXTEEN_KB = 16384
    # Upper bound of the auth provider's signature header plus any TLS record
    # header, MAC, and padding that wrapping adds to each chunk.
    WRAP_TOKEN_ALLOWANCE = 128
    MIME_BOUNDARY = "--Encrypted Boundary"
    CREDSSP = "application/HTTP-CredSSP-session-encrypted"
    KERBEROS = "application/HTTP-Kerberos-session-encrypted"
    SPNEGO = "application/HTTP-SPNEGO-session-encrypted"

    def __init__(self, context: t.Any, protocol: str) -> None:
        log.debug("Initialising WinRMEncryption helper for protocol %s" % protocol)
        self.context = context
        self.protocol = protocol

    def wrap_message(self, message: bytes) -> tuple[str, bytes]:
        log.debug("Wrapping message")
        if self.protocol == self.CREDSSP and len(message) > self.SIXTEEN_KB:
            content_type = "multipart/x-multi-encrypted"
            encrypted_msg = b""
            chunks = [message[i : i + self.SIXTEEN_KB] for i in range(0, len(message), self.SIXTEEN_KB)]
            for chunk in chunks:
                encrypted_chunk = self._wrap_message(chunk)
                encrypted_msg += encrypted_chunk
        else:
            content_type = "multipart/encrypted"
            encrypted_msg = self._wrap_message(message)

        encrypted_msg += self._mime_footer()

        log.debug("Created wrapped message of content type %s" % content_type)
        return content_type, encrypted_msg

    @classmethod
    def max_overhead(cls, protocol: str, message_size: int) -> int:
        """Get the maximum number of bytes wrap_message adds to a message.

        CredSSP messages larger than 16KiB are wrapped in 16KiB chunks, each
        with its own MIME headers and TLS record overhead. Other protocols
        wrap the whole message at once.

        :param protocol: The encryption protocol, e.g. WinRMEncryption.CREDSSP
        :param message_size: The size of the message before it is wrapped
        :return: The maximum number of bytes added by wrapping the message
        """
        chunk_count = 1
        chunk_size = message_size
        if protocol == cls.CREDSSP and message_size > cls.SIXTEEN_KB:
            chunk_count = -(-message_size // cls.SIXTEEN_KB)
            chunk_size = cls.SIXTEEN_KB

        chunk_header = cls._mime_header(protocol, chunk_size + cls.WRAP_TOKEN_ALLOWANCE)
        # The wrapped data is prefixed with a 4 byte length of the signature header.
        chunk_overhead = len(chunk_header) + 4 + cls.WRAP_TOKEN_ALLOWANCE
        return chunk_count * chunk_overhead + len(cls._mime_footer())

    def unwrap_message(self, message: bytes, boundary: str) -> bytes:
        log.debug("Unwrapped message")

        # Talking to Exchange endpoints gives a non-compliant boundary that has a space between the -- {boundary}, not
        # ideal but we just need to handle it.
        parts = re.compile((r"--\s*%s\r\n" % re.escape(boundary)).encode()).split(message)
        parts = list(filter(None, parts))

        message = b""
        for i in range(0, len(parts), 2):
            header = parts[i].strip()
            payload = parts[i + 1]

            expected_length = int(header.split(b"Length=")[1])

            # remove the end MIME block if it exists
            payload = re.sub(rb"--\s*%s--\r\n$" % boundary.encode(), b"", payload)

            wrapped_data = payload.replace(b"\tContent-Type: application/octet-stream\r\n", b"")
            header_length = struct.unpack("<i", wrapped_data[:4])[0]
            header = wrapped_data[4 : 4 + header_length]
            enc_wrapped_data = wrapped_data[4 + header_length :]

            unwrapped_data = self.context.unwrap_winrm(header, enc_wrapped_data)

            actual_length = len(unwrapped_data)

            log.debug("Actual unwrapped length: %d, expected unwrapped length: %d" % (actual_length, expected_length))
            if actual_length != expected_length:
                raise WinRMError(
                    (
                        "The encrypted length from the server does not match the expected length, decryption failed, "
                        + "actual: %d != expected: %d"
                    )
                    % (actual_length, expected_length)
                )
            message += unwrapped_data

        return message

    def _wrap_message(self, message: bytes) -> bytes:
        header, wrapped_data, padding_length = self.context.wrap_winrm(message)
        wrapped_data = struct.pack("<i", len(header)) + header + wrapped_data

        return self._mime_header(self.protocol, len(message) + padding_length) + wrapped_data

    @classmethod
    def _mime_header(cls, protocol: str, length: int) -> bytes:
        payload = "\r\n".join(
            [
                cls.MIME_BOUNDARY,
                "\tContent-Type: %s" % protocol,
                "\tOriginalContent: type=application/soap+xml;charset=UTF-8;Length=%d" % length,
                cls.MIME_BOUNDARY,
                "\tContent-Type: application/octet-stream",
                "",
            ]
        )
        return payload.encode()

    @classmethod
    def _mime_footer(cls) -> bytes:
        return ("%s--\r\n" % cls.MIME_BOUNDARY).encode()
