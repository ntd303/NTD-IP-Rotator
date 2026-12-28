"""Logging bus used by the live log page."""

import logging

from ntd_ip_rotator.logging_setup import LogBus, setup_logging


def test_setup_logging_writes_file_and_publishes_to_bus(tmp_path):
    bus = setup_logging(tmp_path / "logs" / "app.log")
    assert isinstance(bus, LogBus)

    seen = []
    bus.add_listener(seen.append)
    logger = logging.getLogger("ntd.test")
    logger.info("connected to Tor")
    logger.warning("carrier lost")

    messages = [line.message for line in bus.snapshot()]
    assert messages == ["connected to Tor", "carrier lost"]
    assert seen[-1].level == "WARNING"
    assert seen[-1].message == "carrier lost"
    assert (tmp_path / "logs" / "app.log").exists()
    text = (tmp_path / "logs" / "app.log").read_text()
    assert "connected to Tor" in text


def test_log_bus_is_bounded_and_listener_errors_do_not_break_logging():
    bus = LogBus(maxlen=3)

    def bad_listener(_line):
        raise RuntimeError("listener failed")

    bus.add_listener(bad_listener)
    for i in range(5):
        bus.publish("INFO", "ntd", f"line {i}")
    assert [line.message for line in bus.snapshot()] == ["line 2", "line 3", "line 4"]


def test_setup_logging_replaces_previous_handlers(tmp_path):
    first = setup_logging(tmp_path / "a.log")
    second = setup_logging(tmp_path / "b.log")
    logging.getLogger("ntd.again").info("only once")
    assert [line.message for line in first.snapshot()] == []
    assert [line.message for line in second.snapshot()] == ["only once"]
