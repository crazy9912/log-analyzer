import unittest
from engine import correlate, demo_events, summary

class CorrelationTests(unittest.TestCase):
    def test_demo_has_expected_alerts(self):
        names = {f["rule"] for f in correlate(demo_events())}
        self.assertEqual(names, {
            "Authentication brute-force pattern",
            "Successful login after failures",
            "Suspicious shell command",
            "New user account created",
        })
    def test_normal_activity_has_no_alerts(self):
        e=[dict(timestamp=1000,event_id=4624,host="lab",user="alice",src_ip="198.51.100.1")]
        self.assertEqual(correlate(e), [])
    def test_four_failures_not_enough(self):
        e=[dict(timestamp=1000+i*20,event_id=4625,host="lab",user="bob",src_ip="198.51.100.2") for i in range(4)]
        self.assertEqual(correlate(e), [])
    def test_outside_five_minute_window(self):
        e=[dict(timestamp=1000+i*400,event_id=4625,host="lab",user="bob",src_ip="198.51.100.2") for i in range(6)]
        self.assertEqual(correlate(e), [])
    def test_process_heuristic(self):
        e=[dict(timestamp=1000,event_id=4688,host="lab",user="bob",process=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",command_line="powershell.exe -EncodedCommand [REDACTED]")]
        self.assertEqual(correlate(e)[0]["rule"], "Suspicious shell command")
    def test_json_summary(self):
        result=summary(demo_events())
        self.assertEqual(result["events"],12)
        self.assertEqual(result["hosts"],3)
if __name__ == "__main__":
    unittest.main()
