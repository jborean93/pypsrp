# Copyright: (c) 2018, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)


import base64
import collections.abc as c
import enum
import hashlib
import logging
import os
import shutil
import tempfile
import types
import typing as t
import warnings
import xml.etree.ElementTree as ET
import zlib

from pypsrp._utils import get_pwsh_script
from pypsrp.complex_objects import PSInvocationState
from pypsrp.exceptions import WinRMError
from pypsrp.powershell import (
    DEFAULT_CONFIGURATION_NAME,
    PowerShell,
    PSDataStreams,
    RunspacePool,
)
from pypsrp.serializer import Serializer
from pypsrp.shell import Process, SignalCode, WinRS
from pypsrp.wsman import WSMan

log = logging.getLogger(__name__)

CompressionMethod = t.Literal["default", "deflate", "none"]
"""How Client.copy and Client.fetch compress the file while it is sent.

default: Let pypsrp choose, currently the first block is compressed with
    Deflate as a trial and the file is only sent compressed if that made the
    block smaller. This may use other algorithms in the future.
deflate: Always compress with Deflate.
none: Never compress.
"""

_COMPRESSION_METHODS = ("default", "deflate", "none")


class FileShare(enum.IntFlag):
    """What other processes can do with a remote file while Client.fetch reads it.

    This mirrors the .NET System.IO.FileShare flags. Opening the file fails
    if another process already has it open in a way that isn't allowed here.

    READ: Allow other processes to read the file.
    WRITE: Allow other processes to write to the file, like a log. This is
        best effort, the file is read until the end is reached so a file that
        changes while it is fetched can result in a copy that is a mix of the
        old and new data, or that is longer than the file now is.
    DELETE: Allow other processes to delete or rename the file, like log
        rotation. The fetch still reads the original file.
    """

    NONE = 0
    READ = 1
    WRITE = 2
    DELETE = 4


class Client:
    def __init__(
        self,
        server: str,
        **kwargs: t.Any,
    ) -> None:
        """
        Creates a client object used to do the following
            spawn new cmd command/process
            spawn new PowerShell Runspace Pool/Pipeline
            copy a file from localhost to the remote Windows host
            fetch a file from the remote Windows host to localhost

        This is just an easy to use layer on top of the objects WinRS and
        RunspacePool/PowerShell. It trades flexibility in favour of simplicity.

        If your use case needs some of that flexibility you can use these
        functions as a reference implementation for your own functions.

        :param server: The server/host to connect to
        :param kwargs: The various WSMan args to control the transport
            mechanism, see pypsrp.wsman.WSMan for these args
        """
        self.wsman = WSMan(server, **kwargs)

    def __enter__(self) -> "Client":
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        value: BaseException | None,
        traceback: types.TracebackType | None,
    ) -> None:
        self.close()

    def copy(
        self,
        src: str,
        dest: str,
        configuration_name: str = DEFAULT_CONFIGURATION_NAME,
        expand_variables: bool = False,
        *,
        compression: CompressionMethod = "default",
    ) -> str:
        """
        Copies a single file from the current host to the remote Windows host.
        This can be quite slow when it comes to large files due to the
        limitations of WinRM but it is designed to be as fast as it can be.
        During the copy process, the bytes will be stored in a temporary file
        before being copied.

        When copying it will replace the file at dest if one already exists. It
        also will verify the checksum of the copied file is the same as the
        actual file locally before copying the file to the path at dest.

        :param src: The path to the local file
        :param dest: The path to the destination file on the Windows host
        :param configuration_name: The PowerShell configuration endpoint to
            use when copying the file.
        :param expand_variables: Expand variables in path. Disabled by default
            Enable for cmd like expansion (for example %TMP% in path)
        :param compression: How to compress the file while it is sent.
            'default' lets pypsrp choose, currently it compresses the first
            block with Deflate as a trial and only compresses the file if
            that made it smaller. 'deflate' always uses Deflate and 'none'
            disables compression.
        :return: The absolute path of the file on the Windows host
        """
        _validate_compression(compression)
        if expand_variables:
            src = os.path.expanduser(os.path.expandvars(src))
        b_src = src.encode()
        src_size = os.path.getsize(b_src)
        log.info("Copying '%s' to '%s' with a total size of %d" % (src, dest, src_size))

        with RunspacePool(self.wsman, configuration_name=configuration_name) as pool, open(b_src, "rb") as src_file:
            # Get the buffer size of each fragment to send, subtract. Adjust to size of the base64 encoded bytes. Also
            # subtract 82 for the fragment, message, and other header info that PSRP adds. This must be done after
            # the pool is opened as that can raise the max payload size.
            buffer_size = int((self.wsman.max_payload_size - 82) / 4 * 3)

            # With the default compression the first block is compressed as a trial, if that didn't make it smaller
            # the file is sent as is. A sync flush emits everything compressed so far, so the trial is the start of
            # the real stream.
            first_block = src_file.read(buffer_size)
            first_output = first_block
            compressor = None
            if compression == "deflate" or (compression == "default" and first_block):
                compressor = zlib.compressobj(6, zlib.DEFLATED, -15)
                compressed_block = compressor.compress(first_block) + compressor.flush(zlib.Z_SYNC_FLUSH)
                if compression == "deflate" or len(compressed_block) < len(first_block):
                    first_output = compressed_block
                else:
                    compressor = None

            algorithm = "deflate" if compressor else "none"
            log.info("Creating file reader with a buffer size of %d, compression: %s" % (buffer_size, algorithm))
            read_gen = _read_copy_input(src_file, first_block, first_output, buffer_size, compressor)

            command = get_pwsh_script("copy.ps1")
            log.debug("Starting to send file data to remote process")
            powershell = PowerShell(pool)
            powershell.add_script(command).add_argument(dest).add_argument(expand_variables).add_argument(algorithm)
            powershell.invoke(input=read_gen)
            _handle_powershell_error(powershell, "Failed to copy file")

        log.debug("Finished sending file data to remote process")
        for warning in powershell.streams.warning:
            warnings.warn(str(warning))

        output_file = str(powershell.output[-1]).strip()
        log.info("Completed file transfer of '%s' to '%s'" % (src, output_file))
        return output_file

    def execute_cmd(
        self,
        command: str,
        encoding: str = "437",
        environment: dict[str, str] | None = None,
    ) -> tuple[str, str, int]:
        """
        Executes a command in a cmd shell and returns the stdout/stderr/rc of
        that process. This uses the raw WinRS layer and can be used to execute
        a traditional process.

        :param command: The command to execute
        :param encoding: The encoding of the output std buffers, this
            correlates to the codepage of the host and traditionally en-US
            is 437. This probably doesn't need to be modified unless you are
            running a different codepage on your host
        :param environment: A dictionary containing environment keys and
            values to set on the executing process.
        :return: A tuple of
            stdout: A unicode string of the stdout
            stderr: A unicode string of the stderr
            rc: The return code of the process

        Both stdout and stderr are returned from the server as a byte string,
        they are converted to a unicode string based on the encoding variable
        set
        """
        log.info("Executing cmd process '%s'" % command)
        with WinRS(self.wsman, environment=environment) as shell:
            process = Process(shell, command)
            process.invoke()
            process.signal(SignalCode.CTRL_C)

        rc = process.rc if process.rc is not None else -1
        return process.stdout.decode(encoding), process.stderr.decode(encoding), rc

    def execute_ps(
        self,
        script: str,
        configuration_name: str = DEFAULT_CONFIGURATION_NAME,
        environment: dict[str, str] | None = None,
    ) -> tuple[str, PSDataStreams, bool]:
        """
        Executes a PowerShell script in a PowerShell runspace pool. This uses
        the PSRP layer and is designed to run a PowerShell script and not a
        raw executable.

        Because this runs in a runspace, traditional concepts like stdout,
        stderr, rc's are no longer relevant. Instead there is a output,
        error/verbose/debug streams, and a boolean that indicates if the
        script execution came across an error. If you want the traditional
        stdout/stderr/rc, use execute_cmd instead.

        :param script: The PowerShell script to run
        :param configuration_name: The PowerShell configuration endpoint to
            use when executing the script.
        :param environment: A dictionary containing environment keys and
            values to set on the executing script.
        :return: A tuple of
            output: A unicode string of the output stream
            streams: pypsrp.powershell.PSDataStreams containing the other
                PowerShell streams
            had_errors: bool that indicates whether the script had errors
                during execution
        """
        log.info("Executing PowerShell script '%s'" % script)
        with RunspacePool(self.wsman, configuration_name=configuration_name) as pool:
            powershell = PowerShell(pool)

            if environment:
                for env_key, env_value in environment.items():
                    # Done like this for easier testing, preserves the param order
                    log.debug("Setting env var '%s' on PS script execution" % env_key)
                    powershell.add_cmdlet("New-Item").add_parameter("Path", "env:").add_parameter(
                        "Name", env_key
                    ).add_parameter("Value", env_value).add_parameter("Force", True).add_cmdlet(
                        "Out-Null"
                    ).add_statement()

            # so the client executes a powershell script and doesn't need to
            # deal with complex PS objects, we run the script in
            # Invoke-Expression and convert the output to a string
            # if a user wants to get the raw complex objects then they should
            # use RunspacePool and PowerShell directly
            powershell.add_cmdlet("Invoke-Expression").add_parameter("Command", script)
            powershell.add_cmdlet("Out-String").add_parameter("Stream")
            powershell.invoke()

        return "\n".join(powershell.output), powershell.streams, powershell.had_errors

    def fetch(
        self,
        src: str,
        dest: str,
        configuration_name: str = DEFAULT_CONFIGURATION_NAME,
        expand_variables: bool = False,
        *,
        compression: CompressionMethod = "default",
        share_mode: FileShare = FileShare.READ,
    ) -> None:
        """
        Will fetch a single file from the remote Windows host and create a
        local copy. Like copy(), this can be slow when it comes to fetching
        large files due to the limitation of WinRM.

        This method will first store the file in a temporary location before
        creating or replacing the file at dest if the checksum is correct.

        :param src: The path to the file on the remote host to fetch
        :param dest: The path on the localhost host to store the file as
        :param configuration_name: The PowerShell configuration endpoint to
            use when fetching the file.
        :param expand_variables: Expand variables in path. Disabled by default
            Enable for cmd like expansion (for example %TMP% in path)
        :param compression: How to compress the file while it is sent.
            'default' lets pypsrp choose, currently it compresses the first
            block with Deflate as a trial and only compresses the file if
            that made it smaller. 'deflate' always uses Deflate and 'none'
            disables compression.
        :param share_mode: What other processes can do with the file while it
            is fetched, see FileShare. The default only allows other readers
            so fetching a file that is open for writing fails. Add
            FileShare.WRITE to fetch a file that is being written to, like a
            log. This is best effort, if the file changes while it is fetched
            the local copy may not match any version of the file.
        """
        _validate_compression(compression)
        share_value = int(share_mode)
        if share_value < 0 or share_value & ~int(FileShare.READ | FileShare.WRITE | FileShare.DELETE):
            raise ValueError("Invalid share_mode %r, must be a combination of FileShare flags" % share_mode)
        if expand_variables:
            dest = os.path.expanduser(os.path.expandvars(dest))
        log.info("Fetching '%s' to '%s'" % (src, dest))

        with RunspacePool(self.wsman, configuration_name=configuration_name) as pool:
            script = get_pwsh_script("fetch.ps1")
            powershell = PowerShell(pool)
            powershell.add_script(script).add_argument(src).add_argument(expand_variables).add_argument(
                compression
            ).add_argument(share_value)

            temp_fd, path = tempfile.mkstemp()
            try:
                with os.fdopen(temp_fd, mode="wb") as temp_file:
                    writer = _FetchWriter(temp_file, src)

                    log.debug("Starting remote process to output file data")
                    powershell.begin_invoke()
                    while powershell.state == PSInvocationState.RUNNING:
                        powershell.poll_invoke()
                        writer.write_output(powershell.output)

                    _handle_powershell_error(powershell, "Failed to fetch file %s" % src)
                    writer.write_output(powershell.output)
                    writer.finish()

                log.debug("Finished remote process to output file data")

                if writer.data_format is None or not powershell.output:
                    raise WinRMError("Failed to fetch file %s, no hash was returned" % src)
                expected_hash = powershell.output.pop()
                actual_hash = writer.sha256.hexdigest()

                log.debug("Remote Hash: %s, Local Hash: %s" % (expected_hash, actual_hash))
                if actual_hash != expected_hash:
                    raise WinRMError(
                        "Failed to fetch file %s, hash mismatch\nSource: %s\nFetched: %s"
                        % (src, expected_hash, actual_hash)
                    )
                shutil.copy(path, dest)
            finally:
                os.remove(path)

    def close(self) -> None:
        self.wsman.close()

    @staticmethod
    def sanitise_clixml(clixml: str) -> str:
        """
        When running a powershell script in execute_cmd (WinRS), the stderr
        stream may contain some clixml. This method will clear it up and
        replace it with the error string it would represent. This isn't done
        by default on execute_cmd for various reasons but people can call it
        manually here if they like.

        :param clixml: The clixml to parse
        :return: A unicode code string of the decoded output
        """
        output = clixml
        if output.startswith("#< CLIXML"):
            # Strip off the '#< CLIXML\r\n' by finding the 2nd index of '<'
            output = output[clixml.index("<", 2) :]
            element = ET.fromstring(output)
            namespace = element.tag.replace("Objs", "")[1:-1]

            errors: list[str] = []
            for error in element.findall("{%s}S[@S='Error']" % namespace):
                errors.append(error.text or "")

            output = Serializer()._deserialize_string("".join(errors))

        return output


def _validate_compression(compression: str) -> None:
    if compression not in _COMPRESSION_METHODS:
        raise ValueError(
            "Invalid compression '%s', must be one of: %s" % (compression, ", ".join(_COMPRESSION_METHODS))
        )


def _read_copy_input(
    src_file: t.BinaryIO,
    first_block: bytes,
    first_output: bytes,
    buffer_size: int,
    compressor: t.Any,
) -> c.Iterator[list[str]]:
    """Yields the base64 input for copy.ps1, the file data then the hash.

    The data is either the raw file or one raw Deflate stream continuing from
    the compressor passed in, first_output is what the first block became.
    Each input holds at most buffer_size bytes before it is base64 encoded.
    The last data input is sent with the hash to save a round trip.
    """
    sha256 = hashlib.sha256(first_block)
    pending = bytearray(first_output)

    def take(all: bool) -> c.Iterator[str]:
        while len(pending) >= buffer_size or (all and pending):
            yield base64.b64encode(pending[:buffer_size]).decode()
            del pending[:buffer_size]

    held: str | None = None
    for data in iter(lambda: src_file.read(buffer_size), b""):
        log.debug("Reading data of file with size=%d" % len(data))
        sha256.update(data)
        pending += compressor.compress(data) if compressor else data
        for chunk in take(False):
            if held is not None:
                yield [held]
            held = chunk

    if compressor:
        pending += compressor.flush()
    for chunk in take(True):
        if held is not None:
            yield [held]
        held = chunk

    # An empty file is sent as an empty buffer before the hash.
    yield [held or "", base64.b64encode(sha256.hexdigest().encode()).decode()]


class _FetchWriter:
    """Writes the output of fetch.ps1 to a file as it is received.

    The script outputs the format of the data, 'raw' or 'deflate', then the
    file as base64 chunks followed by the hash. The last output is always kept
    back as it could be the hash.
    """

    def __init__(self, file: t.BinaryIO, src: str) -> None:
        self.file = file
        self.src = src
        self.sha256 = hashlib.sha256()
        self.data_format: str | None = None
        self._decompressor: t.Any = None

    def write_output(self, output: list[t.Any]) -> None:
        while len(output) > 1:
            value = output.pop(0)
            if self.data_format is None:
                self.data_format = str(value)
                if self.data_format == "deflate":
                    self._decompressor = zlib.decompressobj(-15)
                elif self.data_format != "raw":
                    raise WinRMError("Failed to fetch file %s, unknown data format" % self.src)
                continue

            data = base64.b64decode(value)
            if self._decompressor:
                # Inflated in bounded pieces so a small input can't expand to a huge buffer.
                while data:
                    self._write(self._decompressor.decompress(data, 1048576))
                    data = self._decompressor.unconsumed_tail
            else:
                self._write(data)

    def finish(self) -> None:
        if self._decompressor:
            self._write(self._decompressor.flush())
            if not self._decompressor.eof:
                raise WinRMError("Failed to fetch file %s, compressed data was incomplete" % self.src)

    def _write(self, data: bytes) -> None:
        self.file.write(data)
        self.sha256.update(data)


def _handle_powershell_error(powershell: PowerShell, message: str) -> None:
    if message and powershell.had_errors:
        errors = powershell.streams.error
        error = "\n".join([str(err) for err in errors])
        raise WinRMError("%s: %s" % (message, error))
