# Copyright: (c) 2026, Jordan Borean (@jborean93) <jborean93@gmail.com>
# MIT License (see LICENSE or https://opensource.org/licenses/MIT)

"""The boundary between the PSRP protocol and a caller's host implementation.

The RunspacePool only talks to a host through a HostDispatcher. The dispatcher
describes the host for the HostInfo sent to the server and runs the host calls
the server makes, so the shape of the caller's host implementation and the
values it is given are not known to the protocol code.
"""

# RunspacePool/PowerShell are only imported for type annotations.
# pyright: reportImportCycles=false

from __future__ import annotations

import dataclasses
import typing as t

from pypsrp.complex_objects import HostInfo, HostMethodIdentifier

if t.TYPE_CHECKING:
    from pypsrp.host import PSHost
    from pypsrp.messages import PipelineHostCall, RunspacePoolHostCall
    from pypsrp.powershell import PowerShell, RunspacePool


@dataclasses.dataclass
class HostResponse:
    """The result of a host call to send back to the server.

    :param value: The method return value, sent as ``mr``
    :param error: An ErrorRecord value if the method failed, sent as ``me``
    """

    value: t.Any = None
    error: t.Any = None


class HostDispatcher(t.Protocol):
    def get_host_info(self) -> HostInfo:
        """The HostInfo describing the host to the server."""
        ...

    def invoke(
        self,
        call: RunspacePoolHostCall | PipelineHostCall,
        runspace: RunspacePool,
        pipeline: PowerShell | None,
    ) -> HostResponse | None:
        """Run a host call from the server.

        The call's ``mp`` args have been deserialized by the pool's value
        codec. Each MS-PSRP host method has a fixed signature so a dispatcher
        can convert the args to the types the host expects.

        :param call: The host call message
        :param runspace: The runspace the host call relates to
        :param pipeline: The pipeline (if any) that the call relates to
        :return: The response to send to the server, None to not respond
        """
        ...


class LegacyHostDispatcher:
    def __init__(
        self,
        host: PSHost,
    ) -> None:
        """
        Dispatches host calls to a pypsrp.host.PSHost through its run_method.

        :param host: The PSHost implementation
        """
        self.host = host

    def get_host_info(self) -> HostInfo:
        return HostInfo(host=self.host)

    def invoke(
        self,
        call: RunspacePoolHostCall | PipelineHostCall,
        runspace: RunspacePool,
        pipeline: PowerShell | None,
    ) -> HostResponse | None:
        # A host call received from the server always contains the method id and args.
        response = self.host.run_method(
            t.cast(HostMethodIdentifier, call.mi),
            t.cast("list[t.Any]", call.mp),
            runspace,
            pipeline,
        )

        # PSHost methods return None for void methods and when they have no
        # result, neither is responded to.
        if response is None:
            return None

        return HostResponse(value=response)


def get_host_dispatcher(host: t.Any) -> HostDispatcher | None:
    """Get the dispatcher for a RunspacePool host, None if there is no host."""
    if host is None:
        return None

    return LegacyHostDispatcher(host)
