
from linux_parser import parse_linux_log


def test_linux_parser():
    records = parse_linux_log("sample_auth_linux.log")

    assert records is not None
    assert len(records) == 7

    assert records[0]["user"] == "admin"
    assert records[0]["ip"] == "192.168.1.50"

    assert records[0]["event"] == "Failed password"
    assert records[5]["event"] == "Accepted password"

    print("Linux parser test passed!")


if __name__ == "__main__":
    test_linux_parser()
