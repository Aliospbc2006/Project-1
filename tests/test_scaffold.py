"""Kiểm tra nhanh môi trường dự án đã cài đặt."""

from importlib.metadata import version

import scapy

import portscan_lab


def test_package_version_matches_installed_distribution() -> None:
    assert portscan_lab.__version__ == "0.1.0"
    assert version("portscan-lab") == portscan_lab.__version__


def test_core_dependency_is_importable() -> None:
    assert scapy.__version__
