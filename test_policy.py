import copy,unittest
from policy import evaluate

def fixture():
    meta={'name':'db-provisioner','namespace':'tenant'}
    return {'kind':'List','apiVersion':'v1','items':[
        {'apiVersion':'rbac.authorization.k8s.io/v1','kind':'Role','metadata':dict(meta),'rules':[{'apiGroups':['apps.kubeblocks.io'],'resources':['clusters'],'verbs':['create','get']}]},
        {'apiVersion':'rbac.authorization.k8s.io/v1','kind':'RoleBinding','metadata':dict(meta),'roleRef':{'apiGroup':'rbac.authorization.k8s.io','kind':'Role','name':'db-provisioner'},'subjects':[{'kind':'ServiceAccount','namespace':'backend','name':'db-worker'}]}]}
class WorkerScope(unittest.TestCase):
    def test_scope(self):
        self.assertTrue(evaluate(fixture(),'db','backend','tenant'))
        mutations=[lambda d:d['items'][0]['rules'][0]['resources'].append('secrets'),lambda d:d['items'][0]['rules'][0]['verbs'].append('patch'),lambda d:d['items'][1]['subjects'][0].update(name='db-api'),lambda d:d['items'][0]['metadata'].update(namespace='wrong'),lambda d:d['items'].append(dict(d['items'][0],kind='ClusterRole')),lambda d:d['items'].pop()]
        for change in mutations:
            d=fixture();change(d);self.assertFalse(evaluate(d,'db','backend','tenant'))
