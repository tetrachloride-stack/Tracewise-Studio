"""CPU estimators trained only on the stream's historical prefix."""
import numpy as np
from numpy.lib.stride_tricks import sliding_window_view

def window(x,n):
    return sliding_window_view(x,n,axis=0).swapaxes(1,2)

def scale(x):
    c=np.median(x,axis=0)
    # A channel that was exactly constant may start to change later.
    s=np.maximum.reduce([np.std(x,axis=0), .005*np.abs(c),np.full_like(c,1e-7)])
    return c,s

class ConvPredictor:
    """Causal 1-D convolution, shared filters, ReLU, dense next-vector prediction.
    Six overlapping 3-step receptive fields, 12 filters, Huber loss and Adam.
    The entire network, including the filters, is trained separately per stream.
    """
    context=8
    def __init__(self,train,seed=902):
        rng=np.random.default_rng(seed)
        d=train.shape[1]
        self.weights=[rng.normal(0,np.sqrt(2/(3*d)),(3*d,12)),np.zeros(12),
                      rng.normal(0,.05,(72,d)),np.zeros(d)]
        m=[np.zeros_like(p) for p in self.weights]
        v=[np.zeros_like(p) for p in self.weights]
        z=np.clip(train,-6,6)
        a=self.features(z)[:len(z)-8]
        y=z[8:]
        for step in range(1,161):
            idx=rng.integers(len(y),size=min(96,len(y)))
            patches=a[idx].reshape(-1,3*d)
            u,b,w,t=self.weights
            hidden=np.maximum(0,patches@u+b).reshape(len(idx),72)
            dy=np.clip(hidden@w+t-y[idx],-1,1)/len(idx)
            dh=((dy@w.T)*(hidden>0)).reshape(-1,12)
            grads=[patches.T@dh,dh.sum(0),hidden.T@dy,dy.sum(0)]
            for j,g in enumerate(grads):
                m[j]=.9*m[j]+.1*g
                v[j]=.999*v[j]+.001*g*g
                self.weights[j]-=.004*(m[j]/(1-.9**step))/(np.sqrt(v[j]/(1-.999**step))+1e-8)
    def features(self,z):
        # First dimension indexes the future target. Nothing at that index enters.
        n,d=z.shape
        return window(window(z,3).reshape(n-2,3*d),6)
    def errors(self,z):
        n,d=z.shape
        x=self.features(np.clip(z,-6,6))[:-1]
        u,b,w,t=self.weights
        pred=np.empty((len(x),d))
        for i in range(0,len(x),512):
            p=x[i:i+512].reshape(-1,3*d)
            pred[i:i+512]=np.maximum(p@u+b,0).reshape(-1,72)@w+t
        return np.abs(z[8:]-pred)

class PCA:
    """Residuals outside the normal linear subspace, with time lags for one signal."""
    def __init__(self,train):
        self.lags=train.shape[1]==1
        x=self.rows(train)
        self.center=x.mean(0)
        cov=np.cov(x.T)
        val,U=np.linalg.eigh(cov)
        size=1+np.searchsorted(np.cumsum(val[::-1]),.9*val.sum())
        self.rank=int(np.clip(size,1,min(len(val)-1,(len(val)+1)//2)))
        b=U[:,-self.rank:]
        self.resid=np.eye(len(val))-b@b.T
    def rows(self,x):
        return window(x,9)[:,:,0] if self.lags else x[8:]
    def errors(self,z):
        return np.abs((self.rows(z)-self.center)@self.resid)

def calibrate(history,errors):
    """Divide by training residual variation. Limit false starts after sustained drift.
    Every 64 observations the scale may rise based on the last 512 past readings.
    """
    denom=np.maximum(np.quantile(history,.985,axis=0),.12)
    z=history/denom
    e=errors/denom
    def merge(a):
        return .7*a.max(axis=1)+.3*np.sqrt(np.mean(a*a,axis=1))
    prev=merge(z)
    raw=merge(e)
    floor=max(.1,np.quantile(prev,.99))
    a=np.r_[prev[-512:],raw]
    offset=min(len(prev),512)
    ref=np.empty_like(raw)
    for i in range(0,len(raw),64):
        p=i+offset
        ref[i:i+64]=max(floor,np.quantile(a[max(0,p-512):p],.965))
    top=np.argsort(-e,axis=1,kind='stable')[:,:3]+1
    return raw/ref,top

class Scorer:
    def __init__(self,history,kind):
        h=np.asarray(history,dtype=float)
        if h.ndim!=2 or not 128<=len(h) or not np.isfinite(h).all():
            raise ValueError('Expected a finite training matrix with at least 128 rows')
        cut=int(len(h)*.75)
        self.c,self.s=scale(h[:cut])
        z=(h-self.c)/self.s
        self.model={'pca':PCA,'cnn':ConvPredictor}[kind](z[:cut])
        self.hist=z[-8:]
        self.cal=self.model.errors(z[cut-8:])
    def score(self,x):
        z=np.vstack([self.hist,(x-self.c)/self.s])
        return calibrate(self.cal,self.model.errors(z))

