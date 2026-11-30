import json, tempfile, threading, unittest
from pathlib import Path
from urllib.request import urlopen, Request
from urllib.error import HTTPError
from http.server import ThreadingHTTPServer
from workbench import Desk, parse, handler
from generate_demo import sample

class DeskTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.path=Path(self.tmp.name)/"cases.db"
        self.d=Desk(self.path)
    def tearDown(self):
        self.tmp.cleanup()
    def test_counts(self):
        r=self.d.report()
        self.assertEqual((r["events"],len(r["alerts"])),(41,5))
    def test_evidence(self):
        a=self.d.report()["alerts"][0]
        e=self.d.evidence(a["key"])
        self.assertEqual(e["trigger"]["id"],a["event_id"])
        self.assertGreaterEqual(e["count"],5)
    def test_persistence(self):
        r=self.d.report()
        self.d.save({"key":r["alerts"][0]["key"],"dataset":r["dataset"],"state":"resolved","note":"Reviewed demo"})
        self.assertEqual(Desk(self.path).report()["alerts"][0]["state"],"resolved")
    def test_empty_note(self):
        r=self.d.report()
        with self.assertRaises(ValueError):
            self.d.save({"key":r["alerts"][0]["key"],"dataset":r["dataset"],"state":"resolved","note":""})
    def test_import(self):
        line=json.dumps(sample()[0])
        self.assertEqual(len(parse(line)),1)
        with self.assertRaises(ValueError): parse(line+"\n"+line)
    def test_stale(self):
        r=self.d.report()
        self.d.load(sample()[:1],"Other")
        with self.assertRaises(ValueError):
            self.d.save({"key":r["alerts"][0]["key"],"dataset":r["dataset"],"state":"reviewing","note":""})
    def test_http(self):
        server=ThreadingHTTPServer(("127.0.0.1",0),handler(self.d))
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        url=f"http://127.0.0.1:{server.server_port}"
        try:
            with urlopen(url+"/") as res: self.assertIn(b"Follow the evidence",res.read())
            with urlopen(url+"/app.js") as res: self.assertIn(b"api",res.read())
            with urlopen(url+"/api/report") as res: self.assertEqual(json.load(res)["events"],41)
            req=Request(url+"/api/reset",data=b"{}")
            with self.assertRaises(HTTPError) as e: urlopen(req)
            self.assertEqual(e.exception.code,403)
            req=Request(url+"/api/reset",data=b"{}",headers={"X-SentinelOps":"desk"})
            with urlopen(req) as res: self.assertEqual(json.load(res)["events"],41)
        finally: server.shutdown();server.server_close();t.join()
