"""Kiểm tra nhanh: gói đã cài đúng phiên bản."""

from importlib.metadata import version

import portscan_lab


def test_package_version_matches_installed_distribution() -> None:
    assert portscan_lab.__version__ == "0.1.0"
    assert version("portscan-lab") == portscan_lab.__version__
