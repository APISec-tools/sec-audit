"""The progress display (tlsscan/progress.py) and the scanner's step counters: a long
scan never looks stuck, and the lines of runs sharing a stream never mix."""

import io
import threading
import unittest
from unittest import mock

from tlsscan.constants import TLS12, TLS13
from tlsscan.progress import Progress, elapsed
from tlsscan.scanner import Scanner


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class Tty(io.StringIO):
    def isatty(self):
        return True


def progress(**kw):
    clock = Clock()
    stream = io.StringIO()
    return Progress(stream, clock=clock, **kw), stream, clock


class ElapsedTests(unittest.TestCase):
    def test_formats(self):
        for seconds, text in ((0.04, "0.0 s"), (0.4, "0.4 s"), (9.94, "9.9 s"), (22.3, "22 s"),
                              (59.4, "59 s"), (60, "1 m 0 s"), (72.4, "1 m 12 s")):
            with self.subTest(seconds):
                self.assertEqual(elapsed(seconds), text)


class LineModeTests(unittest.TestCase):
    """Elsewhere than in a terminal: one line per step done, and keep-alive lines."""

    def test_one_line_per_step_with_its_time(self):
        p, out, clock = progress()
        p("protocol versions", "0 of 5")
        clock.now += 0.4
        p("protocol versions", "5 of 5")  # the same step: nothing written yet
        self.assertEqual(out.getvalue(), "")
        p("cipher suites")
        clock.now += 22
        p.done()
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertRegex(lines[0], r"^  done protocol versions +0\.4 s$")
        self.assertRegex(lines[1], r"^  done cipher suites +22 s$")
        self.assertNotIn("\r", out.getvalue())
        self.assertNotIn("\033", out.getvalue())

    def test_a_long_step_says_it_is_still_going(self):
        p, out, clock = progress(keepalive=15)
        p("cipher suites", "6 accepted so far")
        clock.now += 14
        p.tick()
        self.assertEqual(out.getvalue(), "")  # not yet
        clock.now += 1
        p.tick()
        self.assertEqual(out.getvalue(), "  still cipher suites: 6 accepted so far (15 s)\n")
        clock.now += 5
        p.tick()  # 5 s after the last line: quiet again
        self.assertEqual(out.getvalue().count("still"), 1)
        clock.now += 10
        p.tick()
        self.assertEqual(out.getvalue().count("still"), 2)

    def test_no_keepalive_between_steps(self):
        p, out, clock = progress(keepalive=1)
        clock.now += 60
        p.tick()
        self.assertEqual(out.getvalue(), "")

    def test_say_ends_the_step_first(self):
        p, out, _ = progress(prefix="apim: ")
        p("connecting")
        p.say("red in 3.0 s")
        first, second = out.getvalue().splitlines()
        self.assertRegex(first, r"^apim:   done connecting +0\.0 s$")
        self.assertEqual(second, "apim: red in 3.0 s")

    def test_abandon_leaves_no_done_line(self):
        p, out, _ = progress()
        p("cipher suites")
        p.abandon()
        p.done()
        self.assertEqual(out.getvalue(), "")


class LiveModeTests(unittest.TestCase):
    """In a terminal: the step under way is one line, rewritten in place."""

    def test_the_live_line_is_rewritten_then_replaced_by_the_done_line(self):
        clock, out = Clock(), Tty()
        p = Progress(out, live=True, clock=clock)
        p("protocol versions", "1 of 5")
        p("protocol versions", "2 of 5")
        text = out.getvalue()
        self.assertEqual(text.count("\r\033[K"), 2)
        self.assertTrue(text.endswith("… protocol versions: 2 of 5  0.0 s"))
        self.assertNotIn("\n", text)
        clock.now += 3
        p.tick()  # the timer: same line, new time
        self.assertTrue(out.getvalue().endswith("… protocol versions: 2 of 5  3.0 s"))
        p.done()
        last = out.getvalue().split("\r\033[K")[-1]
        self.assertRegex(last, r"^  ✓ protocol versions +3\.0 s\n$")

    def test_the_live_line_never_wraps(self):
        out = Tty()
        p = Progress(out, live=True, clock=Clock())
        with mock.patch("tlsscan.progress.shutil.get_terminal_size",
                        return_value=mock.Mock(columns=40)):
            p("cipher suites", "x" * 200)
        self.assertLessEqual(len(out.getvalue().split("\r\033[K")[-1]), 40)

    def test_abandon_clears_the_line(self):
        out = Tty()
        p = Progress(out, live=True, clock=Clock())
        p("cipher suites")
        p.abandon()
        self.assertTrue(out.getvalue().endswith("\r\033[K"))

    def test_colour_dims_only_the_time(self):
        out = Tty()
        p = Progress(out, live=True, colour=True, clock=Clock())
        p("connecting")
        self.assertIn("\033[2m  0.0 s\033[0m", out.getvalue())


class QuietTests(unittest.TestCase):
    def test_quiet_shows_only_what_is_asked_for(self):
        out = Tty()
        p = Progress(out, live=True, quiet=True, clock=Clock())
        self.assertFalse(p.live)
        with p:
            p("protocol versions", "1 of 5")
            p.tick()
            p.say("a step")
            p.say("testing https://h.test", quiet_too=True)
        self.assertEqual(out.getvalue(), "testing https://h.test\n")
        self.assertIsNone(p._timer)  # no timer thread either


class ContextTests(unittest.TestCase):
    def test_exit_ends_the_step_or_abandons_it(self):
        p, out, _ = progress()
        with p:
            p("connecting")
        self.assertIn("done connecting", out.getvalue())
        p, out, _ = progress()
        with self.assertRaises(RuntimeError), p:
            p("connecting")
            raise RuntimeError
        self.assertEqual(out.getvalue(), "")

    def test_the_timer_ticks(self):
        p, _, _ = progress()
        ticked = threading.Event()
        with mock.patch("tlsscan.progress.REFRESH", 0.01), \
                mock.patch.object(p, "tick", side_effect=ticked.set):
            with p:
                self.assertTrue(ticked.wait(2))
        self.assertFalse(p._timer.is_alive())


class SharedStreamTests(unittest.TestCase):
    def test_lines_of_parallel_runs_never_mix(self):
        out, lock = io.StringIO(), threading.Lock()
        names = [f"s{i}" for i in range(8)]
        shown = {n: Progress(out, prefix=f"{n}: ", lock=lock) for n in names}

        def run(name):
            p = shown[name]
            for step in range(50):
                p(f"step {step}")
            p.done()
            p.say("green in 1.0 s")
        threads = [threading.Thread(target=run, args=(n,)) for n in names]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), 8 * 51)
        for line in lines:
            self.assertRegex(line, r"^s\d: (  done step \d+ +\d\.\d s|green in 1\.0 s)$")
        for n in names:
            mine = [line for line in lines if line.startswith(f"{n}: ")]
            self.assertEqual(mine[-1], f"{n}: green in 1.0 s")
            self.assertEqual(len(mine), 51)


class ScannerCounterTests(unittest.TestCase):
    """The scanner reports how far a parallel step is: "n of total" or "n accepted"."""

    def setUp(self):
        self.calls = []
        with mock.patch.object(Scanner, "_resolve", return_value="127.0.0.1"):
            self.scanner = Scanner("example.test", 443,
                                   progress=lambda step, detail="": self.calls.append(
                                       (step, detail)))

    def test_versions_count_even_when_a_check_fails(self):
        s = self.scanner
        s._begin("protocol versions", 3)
        answers = iter([object(), None, RuntimeError("cut")])

        def tried(*_a, **_kw):
            a = next(answers)
            if isinstance(a, Exception):
                raise a
            return a
        with mock.patch.object(s, "_try", side_effect=tried):
            self.assertTrue(s.check_version(TLS13))
            self.assertFalse(s.check_version(TLS12))
            with self.assertRaises(RuntimeError):
                s.check_version(TLS12)
        self.assertEqual(self.calls, [("protocol versions", f"{n} of 3") for n in range(4)])

    def test_suites_count_as_they_are_accepted(self):
        s = self.scanner
        s._begin("cipher suites")
        hellos = iter([mock.Mock(cipher=0x1301), mock.Mock(cipher=0x1302), None])
        with mock.patch.object(s, "_try", side_effect=lambda *a, **kw: next(hellos)), \
                mock.patch.object(s, "server_preference", return_value=(None, None)):
            found, _, _ = s.enumerate_ciphers(TLS13)
        self.assertEqual(len(found), 2)
        self.assertEqual(self.calls, [("cipher suites", ""),
                                      ("cipher suites", "1 accepted so far"),
                                      ("cipher suites", "2 accepted so far")])

    def test_no_counting_outside_a_step(self):
        s = self.scanner
        s._begin("key exchange groups", 2)
        s._begin(None)
        s._tick()
        self.assertEqual(self.calls, [("key exchange groups", "0 of 2")])


if __name__ == "__main__":
    unittest.main()
