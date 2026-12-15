# Changelog

## 0.10.0 - 2026-12-15

* Improved performance of PSRP fragment parsing and reassembly, large messages such as `Client.fetch` output were reassembled in quadratic time
* Fix a PSRP fragment that declares more data bytes than remain, it now raises `FragmentError`
* Fix deserialization failing with a `KeyError` when a collection of a type pypsrp has no metadata for contains an object that is referenced elsewhere, like the SharePoint `SupportedUICultures` and `UICulture` properties
  * This affects types such as `[ordered]` dictionaries, `SortedDictionary`, `HashSet`, the generic `Stack<T>` and `Queue<T>`, and enumerables that are not lists, like `Dictionary.ValueCollection`
  * These are still returned as a `GenericComplexObject` with the entries in `property_sets[0]`, but the entries are now deserialized as a `dict`, `list`, or `Queue` rather than being the raw CLIXML string
  * This also changes the value of common nested properties that were previously a CLIXML string, like the `Data` of an exception in an error record, the `Modules` of `Get-Process`, and the drive details on `Get-Item` and `Get-ChildItem` output
  * `System.Object[]` values, which pypsrp itself serializes as `<IE>`, now round trip instead of deserializing to an empty list
* Improved performance of CLIXML deserialization by only serializing an element back to XML when needed
* Improved performance of deserializing strings without any `_xHHHH_` escape sequences
* Fix `HTTP 413` errors when sending large messages, like `Client.copy`, with CredSSP message encryption over HTTP
  * The payload size now accounts for the message encryption overhead, which CredSSP adds to each 16KiB chunk
  * The PSRP fragment size no longer loses its header allowance when the envelope size is raised to 500KiB
* Improved performance of CLIXML serialization and deserialization by building the type lookup tables once rather than on each call
* Improved performance of serializing strings that contain no characters that need escaping, such as the base64 data sent by `Client.copy`
* Improved performance of PSRP message parsing and of debug logging when debug logging is disabled
* Improved performance of collecting large WinRS `Process` output
* Fix serializing a value with metadata that has no tag set changing the metadata, so a later value of a different type serialized with the same metadata used the wrong type
* Fix requests failing with message encryption over HTTP after the server closed an idle connection, or after `WSMan.close()`
  * The message was encrypted with the old authentication context, it is now resent on a new connection
* Fix an error closing a `RunspacePool`, `PowerShell` or `WinRS` object in a `with` block replacing the original error raised in that block
  * A `RunspacePool` that fails to close is now set to `Broken`
* Added the `compression` parameter to `Client.copy` and `Client.fetch` to compress the file while it is transferred
  * `default` lets pypsrp choose, currently the first block of the file is compressed with Deflate as a trial and the file is sent uncompressed if that did not make it smaller, so already compressed files don't pay the cost
  * `deflate` always compresses with Deflate and `none` disables compression
  * Compressible files, like text, transfer 2-2.5x faster
* `Client.copy` and `Client.fetch` now verify the file with a SHA256 hash rather than SHA1
* Added the `share_mode` parameter to `Client.fetch` to control what other processes can do with the file while it is fetched, it takes the new `pypsrp.client.FileShare` flags which mirror `System.IO.FileShare`
  * The default is `FileShare.READ`, the same as before, so fetching a file that is open for writing fails
  * `FileShare.READ | FileShare.WRITE` fetches a file that is being written to, like a log, this is best effort as the local copy may not match any version of a file that changes while it is fetched
* Fix `Client.fetch` failing on an empty file
* `Client.fetch` now reads and sends the file in 1MiB chunks rather than all at once, and writes each chunk locally as it is received
* Fix `PowerShell.invoke` and `begin_invoke` input handling
  * An empty generator no longer raises `StopIteration` and leaves the pipeline waiting for input
  * Any iterator is treated like a generator, previously only a generator was and other iterators failed to serialize
  * Any sequence, like a tuple, is sent as one input object per entry like a list, previously only a list was and other sequences failed to serialize. A `str` or `bytes` value is still a single object
  * A falsy input like `0`, `""` or `False` is now sent, it was previously ignored by the server
  * `None` from a generator or in a sequence is now sent as `$null`, the server rejected it before and a generator yielding `None` ended the input and left the pipeline waiting
  * An empty list no longer sends an end of input message to a pipeline created without input
* Fix `PowerShell.add_script`, `add_cmdlet` and the `merge_*` methods failing with an unclear `ValueError` when the `RunspacePool` has not been opened, they now raise `InvalidRunspacePoolStateError`
* Fix a `PUBLIC_KEY_REQUEST` from the server not starting a key exchange
* Fix `WinRS.receive` raising a `KeyError` when the server returns a stream that was not requested
* Fix serializing a value with the `ToString` tag raising a `TypeError`
* Fix reading the boundary of an encrypted response when it is single quoted or not quoted
* The reconnection backoff now sleeps for the documented `X, 2*X, 4*X, ...` seconds, it was `2*X, 4*X, ...` for the initial authentication request and `X, 3*X, 7*X, ...` for other requests
* Removed the unused retry on HTTP status `425`, `429` and `503` responses, it never ran for `POST` requests and resending a WSMan request that may have been processed is not safe
  * `reconnection_retries` still retries a request when the connection to the server cannot be made
* Improved recovery of WSMan `Receive` requests from network failures
  * A `Receive` is now also resent when the connection is refused or reset, previously only a timeout was retried
  * When a resent `Receive` is rejected because the server is still processing the original, it is resent until the original completes or the operation timeout plus 30 seconds has passed
  * The backoff between retries is capped at 32 times `reconnection_backoff`
* Retry creating a shell up to 2 times when it fails with the transient `ERROR_KEY_DELETED` error
* Fix `RunspacePool.get_available_runspaces()` setting `max_runspaces` to the number of available runspaces
* Fix `PowerShell.invoke` and `begin_invoke` ignoring `apartment_state=ApartmentState.STA` and using the `RunspacePool` apartment state
* Fix `RunspacePool.open()` with a large `application_arguments` value not sending the data that did not fit in the create request, the open waited forever
* Added the `timeout` parameter to `WinRS.send` to override the WSMan operation timeout of the request
* Fix `RunspacePool.is_alive()` raising a read timeout rather than returning `False`
* Fix decoding `_xHHHH_` escape sequences in CLIXML strings, it now matches how PowerShell decodes them
  * A string with `_x` followed by non-hex chars, like `my_xpath`, no longer fails to decode
  * Text with some CJK characters is no longer corrupted when the string also has an escape sequence
  * `_X` is decoded as well as `_x`
  * A lone surrogate is kept rather than failing to decode, and is escaped when serialized
* The type inferred when serializing a Python value without metadata has changed
  * A `float` is serialized as a `System.Double` rather than a `System.Single`
  * An `int` is serialized as the first of `System.Int32`, `System.Int64`, `System.Decimal` or `System.Double` that fits, it was always a `System.Int32`
  * A `datetime` is serialized as a `System.DateTime`, it previously failed
    * A naive `datetime` is an `Unspecified` kind, a UTC `datetime` is a `Utc` kind and any other timezone is converted to the server's local time, like PowerShell does
    * A `DateTime` from the server is still returned as its ISO 8601 string, which can be sent back as is without losing its kind or precision
* Fix serializing a `System.DateTime` with the `DT` tag failing
* Fix serializing a `Queue` or a list as a `Stack` emptying the original object

## 0.9.1 - 2026-03-16

* Fix recursion issue when generating requests HTTP adapter on each new connection

## 0.9.0 - 2026-02-17

* Raised minimum Python version to 3.10
* Added retry handler for WSMan `Receive` operations that can attempt to recover from a network disconnect during a command operation
* Added `no_profile` option to `RunspacePool` to skip loading the user profile on the remote shell
* Added `idle_timeout` option to `RunspacePool` to control the idle timeout, in seconds, of the remote Runspace Pool
* Made an `__enter__` and `__exit__` method for `PowerShell` to allow it to be used with a `with PowerShell(runspace) as ps:` syntax
  * On `__exit__` the pipeline will be closed using the `TERMINATE` signal to clean up any resources on the server end
  * `ps.close()` can also be called manually to clean up any resources and to prep the pipeline to be run again
* Added `clear_streams()` onto a `PowerShell` object to clear the output and `streams` values so it is ready for a subsequent run
* Changed default service name used for Kerberos authentication from `WSMAN` to `host` to match the behaviour on Windows
  * `WSMAN` was used for CredSSP authentication only on the native Windows client while `Negotiate/Kerberos` auth used `host`
  * This should fix errors when authenticating with domain controllers which sometimes fail to register the `WSMAN` service for the host
* Added `is_alive(timeout=...)` on `RunspacePool` to check if the Runspace Pool is still alive and ready for use on the server
* Added `certificate_key_password` option to `WSMan` to support loaded client certificate keys that have been encrypted

## 0.8.1 - 2022-02-22

* Bump `requests-credssp` minimum to new version to support newer encryption format and simpler dependencies


## 0.8.0 - 2022-02-01

* The `CommandParameter` class now uses named keyword arguments
* The `cmd` parameter for `Command` class is now a positional argument
* Ensure each `ps.streams.error` entry contains a `MESSAGE_TYPE` value just like the other stream objects
* Use a default of `None` if a complex custom object has no `ToString` property defined.
* Moved back to using `setuptools` instead of `poetry` as the build system
* Added type annotations to most public classes and methods


## 0.7.0 - 2021-12-13

### Features

* Add `pypsrp.serializer.TaggedValue` which allows the marking of a value with a tag that controls which serialization routine to apply.
  * This only applys to primitive objects, like `U32` as `System.UInt32`, `SS` as `System.Security.SecureString`, etc
  * For a full list of primitive tags see https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-psrp/c8c85974-ffd7-4455-84a8-e49016c20683


## 0.6.1 - 2021-11-19

* Fix `no_proxy` to actually ignore environment proxy settings


## 0.6.0 - 2021-10-21

### Breaking changes

* Dropped support for Python 2.7 and Python 3.5
* Added support for Python 3.10
* Use `poetry` as the packaging and dependency management tool
* Added [pykrb5](https://github.com/jborean93/pykrb5) as extra dependency for Kerberos auth on non-Windows due to a dependecy change on `pyspnego`

### Features

* Use [File.Move](https://docs.microsoft.com/en-us/dotnet/api/system.io.file.move?view=net-5.0) when calling `Client.copy()` to optimistically speed up server side operations


## 0.5.0 - 2020-08-13

### Breaking changes

* Dropped support for Python 2.6 and Python 3.4
* Using `Client.copy()` and `Client.fetch()` doesn't expand variables in the local path by default.

### Features

* Support endpoints that only have `Kerberos` enabled and not just `Negotiate`.
* `Client.copy()` and `Client.fetch()` methods have new `expand_variables` parameter. This can be used to expand variables both in local and remote path.
* Changed authentication library for `Kerberos` and `NTLM` auth to [pyspnego](https://github.com/jborean93/pyspnego).
* Added a context manager for `pypsrp.client.Client` and `pypsrp.wsman.WSMan`. This ensures any resources that the transport utilises will be closed if possible

### Bugfixes

* On Linux, use Kerberos if the `auto` auth provider is specified and no username or password is set. There is still no `NTLM` fallback but `Kerberos` is ideal in this scenario.
* Use SHA256 when calculating the channel bindings token hash if an unknown algorithm is encountered.
* Handle warning messages that are sent to the RunspacePool instead of raising an exception.


## 0.4.0 - 2019-09-19

* Fixed an issue when escaping string in PowerShell that start with `_X`.
* Base relative paths off the PowerShell location and not the process location for file copy and fetch operations.
* Fixed problem when using `fetch()` on PowerShell v2 hosts.
* Changed `Client.copy()` to use PSRP instead of WinRS to better support non-admin scenarios.
* Added explicit `environment` settings for `Client.execute_cmd()` and `Client.execute_ps()`.
* Added `configuration_name` kwargs on `Client.execute_ps()`, `Client.copy()`, and `Client.fetch()` to configure the configuration endpoint it connects to.
* Fixed up message encryption with `gss-ntlmssp` on Linux


## 0.3.1 - 2019-02-26

* Fix issue where `negotiate_delegate=True` did nothing with `pywin32` on Windows
* Fix instances of invalid escape sequences in strings that will break in future Python versions - https://bugs.python.org/issue27364
* Added warning if requests version is older than 2.14.0 as it does not support status retries. Pypsrp will continue but without supporting status retries.
* Fix byte ordering for the PID and RPID values of each PSRP message. This should not be an existing issue on normal hosts but it will make the move to SSH easier in the future
* Support using a direct IPv6 address as the server name
* Manually get Kerberos ticket if the one in the cache has expired and the password is set
* Added explicit documentation to state that on MacOS/Heimdal KRB5 implementations, the Kerberos ticket will persist after running


## 0.3.0 - 2018-11-14

* Added `FEATURE` dict to module to denote whether a feature has been added in installed pypsrp
* Added `read_timeout` to `pypsrp.wsman.WSMan` to control the timeout when waiting for a HTTP response from the server
* Added `reconnection_retries` and `reconnection_backoff` to control reconnection attempts on connection failures
* Changed a few log entries from `info` to `debug` as some of those log entries were quite verbose


## 0.2.0 - 2018-09-11

* Fix issue when deserialising a circular reference in a PSRP object
* Added the ability to specify the `Locale` and `DataLocale` values when creating the `WSMan` object
* Update the max envelope size default if the negotiated version is greater than or equal to `2.2` (PowerShell v3+)


## 0.1.0 - 2018-07-13

Initial release of pypsrp, it contains the following features

* Basic Windows Remote Shell over WinRM to execute raw cmd command or processes
* Various WSMan methods that can be used to execute WSMan commands
* A mostly complete implementation of the PowerShell Remoting Protocol that mimics the .NET System.Management.Automation.Runspaces interface
* Support for a reference host base implementation of PSRP for interactive scripts
* Support for all WinRM authentication protocols like Basic, Certificate, Negotiate, Kerberos, and CredSSP
* Implementation of the Windows Negotiate auth protocol to negotiate between NTLM and Kerberos auth
* Support for message encryption of HTTP with the Negotiate (NTLM/Kerberos) and CredSSP protocol
