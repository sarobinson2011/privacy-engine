import json,resource,time,unittest,sys
from pathlib import Path
from replayable_auth import test_integration
start=time.monotonic();suite=unittest.defaultTestLoader.loadTestsFromModule(test_integration);r=unittest.TextTestRunner(verbosity=2).run(suite)
report={'result':'PASS' if r.wasSuccessful() else 'FAIL','tests':r.testsRun,'failures':len(r.failures),'errors':len(r.errors),'wall_seconds':time.monotonic()-start,'parent_peak_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,'child_peak_rss_kib':resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,'address_space_limit':resource.getrlimit(resource.RLIMIT_AS)[0],'full_stream_processed':False,'actual_admission':False}
print(json.dumps(report,sort_keys=True));
if len(sys.argv)>1:Path(sys.argv[1]).write_text(json.dumps(report,indent=2)+'\n')
sys.exit(0 if r.wasSuccessful() else 1)
