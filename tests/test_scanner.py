import sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"hsi"))
from scanner import audit, html_report
class Tests(unittest.TestCase):
 def test_hooks_and_process(self):
  p=Path(__file__).resolve().parents[1]/"examples/sample_plugin"
  r=audit(p)
  self.assertEqual(r["summary"]["hook_entries"],2)
  self.assertTrue(any(x["id"]=="process_execution" for x in r["findings"]))
 def test_html(self):
  p=Path(__file__).resolve().parents[1]/"examples/sample_plugin"
  self.assertIn("HOOK SURFACE INTELLIGENCE",html_report(audit(p)))
 def test_invalid_json(self):
  with tempfile.TemporaryDirectory() as d:
   (Path(d)/"hooks.json").write_text("{ bad")
   r=audit(Path(d))
   self.assertEqual(len(r["errors"]),1)
   self.assertTrue(any(x["id"]=="invalid_manifest" for x in r["findings"]))
if __name__=="__main__": unittest.main()
