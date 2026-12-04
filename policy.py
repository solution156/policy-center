"""Inspect only the RBAC subset of one rendered DBaaS backend List; never apply."""
import argparse,json,re
from pathlib import Path

RBAC='rbac.authorization.k8s.io'

def evaluate(bundle,release,backend,tenant):
    if not all(isinstance(v,str) and re.fullmatch(r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?',v) for v in (release,backend,tenant)) or backend==tenant:return False
    if not isinstance(bundle,dict) or bundle.get('kind')!='List' or bundle.get('apiVersion')!='v1' or not isinstance(bundle.get('items'),list):return False
    role=release+'-provisioner'; required={'Role','RoleBinding'};seen=set()
    for obj in bundle['items']:
        if not isinstance(obj,dict) or not isinstance(obj.get('apiVersion'),str) or not isinstance(obj.get('kind'),str):return False
        k=obj['kind'];version=obj['apiVersion']; group=version.split('/')[0]
        if group!=RBAC and k not in required|{'ClusterRole','ClusterRoleBinding'}:continue
        md=obj.get('metadata');
        if version!=RBAC+'/v1' or k not in required or k in seen or not isinstance(md,dict) or (md.get('name'),md.get('namespace'))!=(role,tenant):return False
        seen.add(k)
        if k=='Role':
            rules=obj.get('rules'); rule=rules[0] if isinstance(rules,list) and len(rules)==1 else None
            if not isinstance(rule,dict) or set(rule)!={'apiGroups','resources','verbs'} or rule['apiGroups']!=['apps.kubeblocks.io'] or rule['resources']!=['clusters'] or rule['verbs'] not in (['get','create'],['create','get']):return False
        elif obj.get('roleRef')!={'apiGroup':RBAC,'kind':'Role','name':role} or obj.get('subjects')!=[{'kind':'ServiceAccount','namespace':backend,'name':release+'-worker'}]:return False
    return seen==required

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('manifest',type=Path);p.add_argument('release');p.add_argument('backend');p.add_argument('tenant');a=p.parse_args()
    ok=evaluate(json.loads(a.manifest.read_text()),a.release,a.backend,a.tenant);print('worker-rbac/v1:', 'ALLOW' if ok else 'DENY');raise SystemExit(0 if ok else 1)
