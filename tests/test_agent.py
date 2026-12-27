import unittest
from agent import run, MOCK
class Tests(unittest.TestCase):
    def test_mock(self): self.assertEqual(run(MOCK)[0]["rule"],"demo-wide")
    def test_empty(self): self.assertEqual(run('<response status="success"><result><rules/></result></response>'),[])
    def test_api_error(self):
        with self.assertRaises(ValueError): run('<response status="error"/>')
    def test_deny(self):
        xml=MOCK.replace("<action>allow</action>","<action>deny</action>")
        self.assertEqual(run(xml),[])
if __name__=="__main__": unittest.main()
