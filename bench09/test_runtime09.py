import unittest,sys,os
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import numpy as np
from tracewise.engine09 import replay,LiveServer,config
from tracewise.policy09 import decide
from tracewise.forecast09 import Scorer
from tracewise.verify09 import checked

class Core(unittest.TestCase):
    def setUp(self):
        rng=np.random.default_rng(25)
        self.h=rng.normal(size=(384,4))
        self.x=rng.normal(size=(450,4))
        self.x[42:51,1]+=25
        self.x[272:301,2]+=12

    def test_no_future(self):
        for model in ['cnn','pca']:
            fit=Scorer(self.h,model)
            a=fit.score(self.x)[0]
            b=self.x.copy()
            b[193:]+=100
            np.testing.assert_allclose(a[:193],fit.score(b)[0][:193],atol=1e-10)
            np.testing.assert_allclose(a[:193],fit.score(self.x[:193])[0],atol=1e-10)
    def test_signal(self):
        for profile in ('v09','cnn','v08','sensitive','pca'):
            vm=LiveServer(self.h,profile=profile)
            live=[i for i,v in enumerate(self.x) if vm.step(v)]
            offline=[r['index'] for r in replay(self.h,self.x,profile=profile,lean='off')]
            self.assertEqual(live,offline)
            self.assertTrue(live)
    def test_group(self):
        p=config(4,'v09')
        a=np.zeros(100);b=np.zeros(100)
        a[[2,3,7,8,66,67,79,80]]=3
        b[[0,4,76]]=1
        self.assertEqual(decide({'v08':b,'cnn':a},p).tolist(),[3,80])
    def test_lean(self):
        rng=np.random.default_rng(9)
        frames=[({'cnn':rng.uniform(0,5,size=4096),'v08':rng.random(4096)},config(4,'v09'))]
        result=checked(frames,'auto')
        self.assertEqual(result['ticks'],4096)
        if os.environ.get('TRACEWISE_LEAN'):self.assertTrue(result['formal'])
    def test_bad_input(self):
        vm=LiveServer(self.h)
        for v in ([1,2], [1,2,3,np.inf],[1,None,2,3]):
            with self.assertRaises(ValueError):vm.step(v)
        self.assertEqual(vm.i,0)
        with self.assertRaises(ValueError):list(replay(self.h,self.x,profile='external',lean='off'))
    def test_profile_edges(self):
        for d in (1,4):
            x=np.ones((d*100, d));h=np.ones((240,d))
            self.assertEqual(list(replay(h,x,lean='off')),[])
    def test_broken_relation(self):
        z=np.linspace(0,10,400)
        h=np.column_stack([z,z,z])
        readings=np.array([[9.,1.,9.]])
        a=Scorer(h,'pca').score(readings)[0]
        self.assertGreater(a[0],3)

