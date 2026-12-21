#!/usr/bin/env python3
"""Offline Package U cohort timing census from the selected runner, not OP01."""
import importlib.util
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE/'lifecycle'))
import sp218_observations as observations

spec=importlib.util.spec_from_file_location('u_setup',HERE/'sp218-u-setup.py')
u=importlib.util.module_from_spec(spec);spec.loader.exec_module(u)


class Selection:
    poll_attempts=u.UOpsIO.poll_attempts
    poll_interval_seconds=u.UOpsIO.poll_interval_seconds


def census():
    selected=observations.segments()
    assert len(selected)==39 and all(row['seconds']==338 for row in selected.values())
    io=Selection()
    setup=sum(u.setup_bound_seconds(io).values())
    ordinary=u.original_bound_seconds(io)
    result=[]
    for name,row in selected.items():
        P=row['planning_seconds']; wallets=len(row['wallets'])
        extra=(2+wallets)*u.op01.HTTP_BOUND_SECONDS
        result.append({'segment':name,'planning_seconds':P,'wallets':wallets,'op05_part':row['op05_part'],
                       'disabled_latest_start_G_plus_at600':479-P,
                       'enabled_candidate_min_lifetime':121+280+setup+2*ordinary+extra+P,
                       'enabled_reference_min_lifetime':121+160+5*ordinary+extra+P})
    return result


if __name__=='__main__':
    import json
    print(json.dumps(census(),indent=2,sort_keys=True))
