// An animated signal field for the overview. This is an illustration, not telemetry.
function signalField(canvas) {
  const c=canvas.getContext('2d',{alpha:true});
  const reduced=matchMedia('(prefers-reduced-motion:reduce)').matches;
  let last=-100, onScreen=true;
  const obs=new IntersectionObserver(([entry])=>{onScreen=entry.isIntersecting});
  obs.observe(canvas);
  function draw(now) {
    if(!canvas.isConnected){obs.disconnect();return}
    if(!reduced)requestAnimationFrame(draw);
    if(!onScreen || now-last<58) return;
    last=now;
    const d=Math.min(2,devicePixelRatio||1);
    const w=Math.round(canvas.clientWidth*d),h=Math.round(canvas.clientHeight*d);
    if(!w||!h)return;
    if(canvas.width!==w || canvas.height!==h){canvas.width=w;canvas.height=h}
    c.setTransform(w/890,0,0,h/510,0,0);
    c.clearRect(0,0,890,510);
    const t=reduced?0:now*.00052;
    const peak=(x)=>Math.exp(-x*x);
    function y(x,z) {
      const tower=peak((x-535-92*z-32*z*z+8*Math.sin(t+2*z))/(102+20*Math.cos(t*.66+z)));
      const valley=peak((x-765+55*z)/120);
      const shoulder=peak((x-253+68*z-20*Math.cos(t))/(99+40*z));
      return 306+116*z-212*tower*(1-.35*z*z)+54*valley*(1-z*.6)-55*shoulder
        +14*Math.sin(x*.018+z*2.1+t)+16*Math.cos(x*.009-z*3.2+t*.65)-44*peak((x-885-108*z)/89);
    }
    const shade=c.createLinearGradient(0,0,870,0);
    for(const [f,col] of [[0,'#ffffff00'],[.14,'#bfd6ff30'],[.35,'#72bfff'],[.55,'#286dff'],[.77,'#1433e2'],[1,'#3884ff']])shade.addColorStop(f,col);
    c.lineWidth=.74;
    for(let i=0;i<105;i++){
      const z=i/52-1;
      c.beginPath();
      for(let x=0;x<907;x+=4)c.lineTo(x,y(x,z));
      c.strokeStyle=shade;
      c.globalAlpha=(.15+.62*(1-z*z))*(i%5===0?1:.73);
      c.stroke();
      if(i%2===0) {
        c.fillStyle=shade;
        c.globalAlpha=.5;
        for(let x=0;x<900;x+=12){
          let a=x+(z+1)*18;
          c.fillRect(a-1,y(a,z)-.9,1.8,1.8);
        }
      }
    }
    for(let i=0;i<91;i++) {
      c.beginPath();
      for(let j=0;j<=45;j++){
        const z=j/22.5-1,x=i*10+(z+1)*18;
        c.lineTo(x,y(x,z));
      }
      c.strokeStyle=shade;c.globalAlpha=.22;c.lineWidth=.65;c.stroke();
    }
    for(let j=0;j<3;j++){
      const z=j===0?-.46:j===1?.44:.02;
      c.beginPath();
      for(let x=0;x<900;x+=2)c.lineTo(x,y(x,z));
      c.globalAlpha=j===2?.95:.5;
      c.lineWidth=j===2?2:1;
      c.strokeStyle=shade;c.stroke();
      for(let k=0;k<5;k++) {
        const a=(t*66+k*163+j*103)%810+85,b=y(a,z);
        c.fillStyle='#fff';c.beginPath();c.arc(a,b,3,0,Math.PI*2);c.fill();c.lineWidth=1.4;c.stroke();
      }
    }
    c.globalAlpha=1;
    const dot=canvas.parentElement.querySelector('.pin');
    if(dot) {dot.style.left=(535-8*Math.sin(t))/8.9+'%';dot.style.top=y(535-8*Math.sin(t),.02)/5.1+'%'}
  }
  requestAnimationFrame(draw);
}
