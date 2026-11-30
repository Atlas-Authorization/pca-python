"""Names every failed or errored test of a pytest junit file, with its message: mutmut holds the stats run's own report back."""
import re
import sys
import xml.etree.ElementTree as E

try:
    tree = E.parse(sys.argv[1])
except (OSError, E.ParseError) as e:
    sys.exit("no junit report of the stats run: %s" % e)
for c in tree.iter("testcase"):
    for f in list(c.findall("failure")) + list(c.findall("error")):
        print("::error::stats run FAILED %s::%s: %s" % (c.get("classname"), c.get("name"), (f.get("message") or "")[:1500]))
        print((f.text or "")[-3000:])
        # the PINNED line is in the message, or only in the failure text when the message holds the test's locals
        for m in re.finditer(r"PINNED\t(\S+)\t([0-9a-f]{64})", (f.get("message") or "") + "\n" + (f.text or "")):
            print("NEWPIN\t%s\t%s" % m.groups())  # a pin line ready to paste into the pin table
            break
