import json, os, sys
path = sys.argv[1]; d = json.loads(sys.argv[2])
os.makedirs(os.path.dirname(path), exist_ok=True)
tmp = path + ".tmp"
open(tmp,"w").write(json.dumps(d, indent=2))
os.replace(tmp, path)
