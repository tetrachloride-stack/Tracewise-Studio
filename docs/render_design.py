"""Render the four-page Tracewise design brief with ReportLab and Studio's Inter fonts.

Run python docs/render_design.py from a repository containing studio/fonts.
Pass --fonts PATH for a different Inter font directory. The document reports a
frozen demonstration. New benchmark runs do not silently change its numbers.
"""
import argparse
from pathlib import Path
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas

HERE = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--fonts", type=Path, default=HERE.parent / "studio" / "fonts")
parser.add_argument("--out", type=Path, default=HERE / "Tracewise_Design.pdf")
args = parser.parse_args()
for key, filename in (("Inter", "Inter_400Regular.ttf"), ("InterBold", "Inter_700Bold.ttf")):
    pdfmetrics.registerFont(TTFont(key, str(args.fonts / filename)))
W, H = A4
L, R = 39, W-39
B = R-L
navy, ink, body, sub = "#102345", "#14294D", "#32496A", "#536985"
blue, pale, line = "#174CEC", "#EFF5FF", "#D6E2F3"
teal, mint = "#00765B", "#E6F7F1"
red, rose = "#AE3420", "#FFF1EA"
white = "#FFFFFF"
pdf = canvas.Canvas(str(args.out), pagesize=A4, pageCompression=1, invariant=1)
pdf.setTitle("Tracewise Studio 2.6 | Incident intelligence and approval design")
pdf.setAuthor("Tracewise")
pdf.setSubject("Architecture, evidence matching, human review policy and a reproducible Spark failure")
pdf.setCreator("Tracewise design generator")
def fill(color): pdf.setFillColor(colors.HexColor(color))
def stroke(color): pdf.setStrokeColor(colors.HexColor(color))
def box(x, y, w, h, color, radius=0, border=None):
    fill(color)
    if border: stroke(border)
    pdf.setLineWidth(0.7)
    pdf.roundRect(x, H-y-h, w, h, radius, stroke=bool(border), fill=1)
def rule(x, y, x2, y2, color=line, wide=.7):
    stroke(color)
    pdf.setLineWidth(wide)
    pdf.line(x,H-y,x2,H-y2)
def dot(x,y,r,color=blue):
    fill(color)
    pdf.circle(x,H-y,r,stroke=0,fill=1)
def width(t,size,bold=False):
    return pdfmetrics.stringWidth(t, "InterBold" if bold else "Inter", size)
def text(x,y,t,size=10,color=body,bold=False,align="left",cap=None):
    font="InterBold" if bold else "Inter"
    real=width(t,size,bold)
    if cap is not None and real>cap+.1: raise ValueError((t,real,cap))
    xx=x-({"left":0,"right":1,"middle":.5}[align])*real
    if xx < L-1 or xx+real > R+1 or y<20 or y>H-19: raise ValueError((t,xx,real))
    pdf.setFont(font,size)
    fill(color)
    pdf.drawString(xx,H-y,t)
def para(x,y,w,t,size=10.6,leading=15,color=body,bold=False,limit=None):
    lines=[]
    run=""
    for word in t.split():
        s=(run+" "+word).lstrip()
        if width(s,size,bold)>w:
            lines.append(run)
            run=word
        else:
            run=s
    if run: lines.append(run)
    if limit is not None and len(lines)>limit: raise ValueError((lines,limit))
    for i,txt in enumerate(lines): text(x,y+i*leading,txt,size,color,bold,cap=w)
    return y+len(lines)*leading
def k(x,y,s,color=blue):
    text(x,y,s.upper(),8.4,color,True)
def h(x,y,s):
    text(x,y,s,15.5,navy,True)
def header(page,section,title,subhead):
    pdf.bookmarkPage("section"+str(page))
    pdf.addOutlineEntry(section,"section"+str(page))
    text(L,39,"Tracewise",16,navy,True)
    xx=L+width("Tracewise",16,True)+6
    text(xx,39,"Studio 2.6",16,blue,True)
    text(R,38,"IITM FEDEX SMART CENTER  /  SYSTEM DESIGN",8.5,sub,True,"right")
    rule(L,53,R,53)
    k(L,79,"0"+str(page)+"    /    "+section)
    text(L,114,title,26,navy,True,cap=B)
    para(L,136,B,subhead,11.1,15.7,body,limit=3)
    rule(L,795,R,795)
    text(L,815,"TRACEWISE   /   LOCAL CPU EDITION",8,sub,True)
    text(R,815,f"{page}    /    4",8.8,blue,True,"right")
def triangle(x,y,d='right',color=blue):
    coords={'right':[(x-5,y-3),(x,y),(x-5,y+3)],'down':[(x-3,y-5),(x,y),(x+3,y-5)],
            'left':[(x+5,y-3),(x,y),(x+5,y+3)]}[d]
    p=pdf.beginPath()
    p.moveTo(coords[0][0],H-coords[0][1])
    for a,b in coords[1:]:p.lineTo(a,H-b)
    p.close()
    fill(color)
    pdf.drawPath(p,stroke=0,fill=1)
def link(x,y,s,url):
    text(x,y,s,9.1,blue,True)
    w=width(s,9.1,True)
    rule(x,y+2,x+w,y+2,blue,.48)
    pdf.linkURL(url,(x,H-y-3,x+w,H-y+10),relative=0,thickness=0)
def topic(y,label,desc):
    text(L,y,label,11.4,ink,True,cap=147)
    para(L+155,y,B-155,desc,10.25,14.2,limit=3)
def gridrow(y,cols,labels,colors_,bolds,size=10):
    for j,(x,txt,clr,bo) in enumerate(zip(cols,labels,colors_,bolds)):
        text(x,y,txt,size,clr,bo,cap=(cols[j+1] if j+1<len(cols) else R)-x-6)
def page1():
    header(1,"System overview","From one alert to a reviewable plan",
        "Tracewise investigates an alert, identifies the affected operation and gives an engineer a proposed repair with its evidence. Only the engineer can approve a specific revision.")
    box(L,177,B,282,pale,14)
    k(L+17,200,"Investigation flow")
    text(R-17,200,"Local browser and Python service",9,sub,False,"right")
    w=(B-34-2*20)/3
    def stage(col,row,n,name,desc,filled=False):
        x=L+17+col*(w+20)
        y=214+row*113
        box(x,y,w,94,navy if filled else white,9, None if filled else line)
        text(x+12,y+20,str(n).zfill(2),8.6,"#89C3FF" if filled else blue,True)
        text(x+12,y+39,name,11.6,white if filled else navy,True,cap=w-23)
        para(x+12,y+56,w-22,desc,9.4,12.2,"#E9F4FF" if filled else body,limit=3)
    stage(0,0,1,"Observe","Receive a signal with its execution records or a metric series.")
    stage(1,0,2,"Detect","Match the attempt. Check success, failure or missing evidence.")
    stage(2,0,3,"Investigate","Read the outcome, diagnostics and relevant changes.")
    stage(2,1,4,"Diagnose","Rank hypotheses. Ask Dory for a second opinion when eligible.")
    stage(1,1,5,"Recommend","Build a typed plan and check its evidence and policy in Lean.")
    stage(0,1,6,"Human review","Approve, reject or send back. Export the decision and trace.",True)
    for i in range(2):
        x=L+17+w+i*(w+20)
        rule(x+3,261,x+17,261,blue,1.2)
        triangle(x+17,261)
        rule(x+3,374,x+17,374,blue,1.2)
        triangle(x+3,374,'left')
    x=R-17-w/2
    rule(x,310,x,325,blue,1.2)
    triangle(x,325,'down')
    text(L+17,444,"Weak evidence keeps approval locked. A confirmed healthy run can clear the alert.",9.3,ink,True,cap=B-34)
    h(L,492,"What each component controls")
    topic(520,"Browser and intake","The browser sends one UTF-8 file to a loopback server. The server validates up to 1 MiB and 256 records, then binds the upload to a SHA-256 digest.")
    rule(L,561,R,561)
    topic(581,"Investigation engine","Python selects records within scope, orders the events and checks dependencies. It keeps the source timeline separate from the sequence of tool calls.")
    rule(L,622,R,622)
    topic(642,"Decision service","The server owns each report. Lean checks formal conditions before review and again at approval. The app records decisions without writing to the investigated systems.")
    box(L,699,B,76,navy,10)
    text(L+15,720,"Where the full workflow runs",11.4,white,True)
    para(L+15,739,B-30,"The local 2.6 release uses engine 2.4.7, Dory 2.0 4B and native Lean 4.37.1. The earlier hosted demo has three preset scenarios and uses translated policy checks. Use the local app for uploads.",9.8,13.3,"#DCEBFF",limit=3)
    pdf.showPage()
def page2():
    header(2,"Evidence and diagnosis","Which failure explains the alert?",
        "A signal can trigger an investigation. To name a cause, Tracewise needs evidence that matches the failed operation and was already available at the decision cutoff.")
    h(L,192,"1    Bind evidence to one execution")
    para(L,213,B,"Match the component, run, attempt and operation, or trace and span identifiers. Follow explicit links to a failed dependency. Reject unrelated attempts and late observations. A conflict in terminal outcomes prevents approval.",10.6,15,limit=3)
    box(L,261,B,57,pale,8)
    for i,(name,note) in enumerate([("Event time","The source event occurs."),("Observation time","The evidence becomes visible."),("Decision cutoff","Later records are excluded.")]):
        x=L+15+i*171
        text(x,282,name,10.7,blue,True)
        text(x,301,note,9.15,body)
        if i<2:text(x+145,286,"≤",16,blue,True)
    h(L,354,"2    Separate a deviation from a failure")
    para(L,374,B,"For a metric upload, compare the latest value with at least eight earlier samples. Use the median and median absolute deviation (MAD) to estimate a typical range. A floor keeps a steady series from producing a zero-width range.",10.6,15,limit=3)
    box(L,422,B,37,"#F4F7FC",7)
    text(L+13,445,"Half-width = max(3.5 × 1.4826 × MAD, 1% of |median|, 0.000000001)",10.35,ink,True,cap=B-26)
    para(L,480,B,"A spike alone cannot identify a cause. Plain logs provide context. When the attempt or its outcome is missing, the report states what to retrieve next.",10.6,15,limit=2)
    h(L,532,"3    Compare competing explanations")
    para(L,552,B,"The engine scores admissible hypotheses. A winner needs at least 6 points and a lead of 2 or more over the runner-up. The scores measure relative support. They are not probabilities.",10.6,15,limit=3)
    k(L,603,"Spark replay   /   engine scores")
    text(R,603,"Minimum 6    ·    Lead required 2",8.8,sub,False,"right")
    start=L+194
    for i,(name,points) in enumerate([("Schema mismatch",7),("Application argument type",4),("Application field type",4)]):
        y=626+i*22
        text(L,y,name,10,ink,i==0)
        box(start,y-8,255,9,"#EFF3F9",3)
        box(start,y-8,points*32,9,blue if i==0 else "#A0B8DC",3)
        text(R-14,y,str(points),10.5,blue if i==0 else ink,True,"right")
    rule(start+192,613,start+192,675,navy,.8)
    box(L,696,B,79,pale,9)
    text(L+14,717,"Dory reviews the evidence independently",11.4,ink,True)
    para(L+14,736,B-28,"The CPU model sees candidate names and retrieved records with the engine’s scores and verdict hidden. It returns a candidate ID and source ID, or abstains. A claimed match must pass the citation check. The model cannot create a repair.",9.8,13.2,body,limit=3)
    pdf.showPage()
def page3():
    header(3,"Repair and approval","What makes a plan eligible?",
        "The engine can investigate more failures than it can recommend repairs for. Studio 2.6 allows approval for two plan types. Other cases can request more evidence.")
    h(L,189,"Evidence required for a repair")
    box(L,205,B,69,pale,8)
    text(L+13,226,"Schema mismatch",11.1,blue,True)
    para(L+13,244,B-26,"Link the native failure to the affected dataset, column, expected and supplied types, producer file and contract revision. Review the mapping and reconcile rejected rows.",10.1,14,limit=2)
    box(L,284,B,81,"#F3F6FB",8)
    text(L+13,305,"Permission denied",11.1,navy,True)
    para(L+13,323,B-26,"Require the denial, binding change, prior policy and a prior success for the same scope. Compare keeping the denial, restoring the exact binding and broadening access. Only the verified restoration can proceed to review.",10.1,14,limit=3)
    h(L,397,"How the approval gate works")
    para(L,419,B,"Python checks chronology, the source records, the repair target and proof receipts. It sends Lean a set of flags and numeric IDs. The policy checks the claim and citations against the permitted choices and retrieved records.",10.4,14.8,limit=3)
    box(L,470,B,60,navy,8)
    text(L+14,490,"Authorization requires three conditions",10,"#9BD0FF",True)
    text(L+14,513,"Eligible plan    +    unchanged revision    +    explicit approval",12,white,True,cap=B-28)
    para(L,552,B,"An unsupported model claim, a missing source or a stale revision blocks approval. Lean checks the encoded policy. It relies on Python to represent the evidence accurately and cannot prove the truth of a log or the effect of a future repair.",10.4,14.8,limit=3)
    h(L,620,"What the engineer receives")
    para(L,641,B,"The package includes the causal chain, confidence, citations, risk, impact, validation plan and rollback steps. The engineer can export JSON, readable HTML and the investigation trace. Approval records a decision for that revision only.",10.4,14.8,limit=3)
    box(L,695,B,80,pale,9)
    text(L+14,715,"Privacy and trust boundary",11,navy,True)
    para(L+14,733,B-28,"Studio treats file contents as data, screens instruction-like text and masks recognized secrets and personal details. Remove sensitive data before upload. The local session keeps results in memory. Removing a run does not erase exported files.",9.8,13.2,body,limit=3)
    pdf.showPage()
def page4():
    header(4,"Validation","One Spark failure, two checks",
        "A local Spark 3.5.7 reader failed while summing passenger counts across two real NYC yellow taxi files. We tested the proposed mapping and the approval policy separately.")
    box(L,172,B,82,navy,10)
    for i,(val,unit) in enumerate([("5,980,721","Trip rows retained"),("0","New null values"),("7,919,029","Passenger total")]):
        x=L+17+i*170
        if i:rule(x-13,191,x-13,235,"#36537D")
        text(x,210,val,21.2,white,True)
        text(x,233,unit,10.1,"#C2DBFE")
    h(L,287,"What the investigator saw")
    para(L,307,B,"Spark inferred DOUBLE from January. February supplied INT64 for passenger_count. The export adapter checked the exception against both Parquet schemas and supplied a structured error code. Studio identified a schema mismatch with medium confidence.",10.3,14.6,limit=3)
    cols=[L+8,L+158,L+266,L+377]
    box(L,353,B,24,pale,4)
    gridrow(369,cols,["Source month","Trip rows","Original nulls","Passenger total"],[navy]*4,[True]*4,9.5)
    for i,row in enumerate([["January 2023","3,066,766","71,743","4,080,815"],["February 2023","2,913,955","76,817","3,838,214"]]):
        gridrow(394+24*i,cols,row,[body]*4,[False]*4,10)
        rule(L,402+24*i,R,402+24*i)
    text(L,447,"Recorded CPU run",10.8,ink,True)
    para(L,465,B,"Three tool calls retrieved three records. Dory chose the Spark failure as support in one inference with 423 input and 22 output tokens. Model review took 88.5 seconds of the 102.2-second investigation. The staging approval in the demo was scripted.",10.1,14.2,limit=3)
    h(L,526,"Two independent checks")
    for i,(msg,detail,shade,color) in enumerate([
        ("Evidence removed  /  approval blocked","Removing the cited Spark error from a copy made the plan ineligible. Lean also rejected the previous approval for the changed package.",rose,red),
        ("Mapping tested  /  totals preserved","A separate Spark job read each month, cast the column to DOUBLE and combined the results. Row counts, null counts and sums matched each source. No production data changed.",mint,teal)]):
        y=540+75*i
        box(L,y,B,66,shade,8)
        text(L+13,y+19,msg,10.5,color,True)
        para(L+13,y+36,B-26,detail,9.6,12.4,body,limit=3)
    para(L,706,B,"This is a structured replay of one known failure class. The original business impact was unavailable, so the UI’s severity label is unverified. The result does not measure general accuracy or validate other columns.",9.7,13.5,sub,limit=3)
    k(L,764,"Sources")
    link(L+60,764,"NYC TLC trip records","https://www.nyc.gov/site/tlc/about/tlc-trip-record-data.page")
    link(L+186,764,"Spark investigation log (D-045 and D-045a)","https://github.com/mahardisetyoso/nyc_taxi_supply_demand_analysis/blob/main/DECISIONS.md")
    pdf.showPage()
for page in [page1,page2,page3,page4]:page()
pdf.save()
