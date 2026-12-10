import pytest

from pypsrp._utils import (
    get_hostname,
    version_equal_or_newer,
)


@pytest.mark.parametrize(
    "version, reference_version, expected",
    [
        ["2.2", "2.3", False],
        ["2.3", "2.3", True],
        ["2.4", "2.3", True],
        ["3", "2.3", True],
        ["3.0", "2.3", True],
        ["1", "2.3", False],
        ["1.0", "2.3", False],
        ["2.3.0", "2.3", True],
        ["2.3.1", "2.3", True],
        ["2.3", "2.3.0", True],
        ["2.3", "2.3.1", False],
    ],
)
def test_version_newer(version: str, reference_version: str, expected: bool) -> None:
    assert version_equal_or_newer(version, reference_version) == expected


@pytest.mark.parametrize(
    "url, expected",
    [
        # hostname
        ["http://hostname", "hostname"],
        ["https://hostname", "hostname"],
        ["http://hostname:1234", "hostname"],
        ["https://hostname:1234", "hostname"],
        ["http://hostname/path", "hostname"],
        ["https://hostname/path", "hostname"],
        ["http://hostname:1234/path", "hostname"],
        ["https://hostname:1234/path", "hostname"],
        # fqdn
        ["http://hostname.domain.com", "hostname.domain.com"],
        ["https://hostname.domain.com", "hostname.domain.com"],
        ["http://hostname.domain.com:1234", "hostname.domain.com"],
        ["https://hostname.domain.com:1234", "hostname.domain.com"],
        ["http://hostname.domain.com/path", "hostname.domain.com"],
        ["https://hostname.domain.com/path", "hostname.domain.com"],
        ["http://hostname.domain.com:1234/path", "hostname.domain.com"],
        ["https://hostname.domain.com:1234/path", "hostname.domain.com"],
        # ip address
        ["http://1.2.3.4", "1.2.3.4"],
        ["https://1.2.3.4", "1.2.3.4"],
        ["http://1.2.3.4:1234", "1.2.3.4"],
        ["https://1.2.3.4:1234", "1.2.3.4"],
        ["http://1.2.3.4/path", "1.2.3.4"],
        ["https://1.2.3.4/path", "1.2.3.4"],
        ["http://1.2.3.4:1234/path", "1.2.3.4"],
        ["https://1.2.3.4:1234/path", "1.2.3.4"],
    ],
)
def test_get_hostname(url: str, expected: str) -> None:
    assert expected == get_hostname(url)
