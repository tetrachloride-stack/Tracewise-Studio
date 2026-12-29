"""Drive a disposable Studio session with a local Chromium executable and Playwright."""
from pathlib import Path
import argparse, json, hashlib
from playwright.sync_api import sync_playwright

ROOT=Path(__file__).resolve().parents[1]
SAMPLES=ROOT/'upload_examples'

def verify(port,chrome,shots):
    url='http://127.0.0.1:'+str(port)
    checks,errors,external,receipts=[],[],[],[]
    def ok(what,cond):
        if not cond:raise AssertionError(what)
        checks.append(what)
    with sync_playwright() as pw:
        b=pw.chromium.launch(executable_path=chrome,headless=True,args=['--disable-gpu','--disable-background-networking','--disable-component-update','--no-first-run'])
        p=b.new_page(viewport=dict(width=1440,height=850),accept_downloads=True)
        p.set_default_timeout(17000)
        def route(r):
            if r.request.url.startswith(url+'/'):r.continue_()
            else:external.append(r.request.url.split(':')[0]);r.abort()
        p.route('**/*',route)
        p.on('pageerror',lambda err:errors.append(str(err)))
        def click(a):p.locator('[data-act="'+a+'"]:visible').first.click()
        def shot(name):
            if shots:
                shots.mkdir(parents=True,exist_ok=True)
                p.wait_for_timeout(230)
                p.screenshot(path=shots/(name+'.png'))
        def preview():
            p.wait_for_selector('#input-state .selected-file, #input-error:visible')
            ok('Validated file preview',p.locator('#investigate-file').is_enabled())
        def submit():
            with p.expect_response(url+'/api/upload', timeout=322000) as response:
                p.locator('#investigate-file').click()
            result=response.value.json()
            assert response.value.ok, result.get('error')
            p.wait_for_function('id=>window.document.querySelector(".imported") && current.id===id && !pending',arg=result['id'])
            d=result['report']
            g=d['studio_gate']
            ok('Local, immutable capture', result['scenario']=='upload' and result['receipt']['source_unchanged'] and not result['receipt']['changes_applied'] and not result['receipt']['cloud_calls'])
            ok('Native Lean policy applied', g['formal'] and g['version']=='4.37.1' and not g['authorized'])
            receipts.append(dict(format=result['receipt']['upload']['format'],verdict=d['verdict'],eligible=g['eligible'],
                                 model=d['dory_review']['status'],usage=d['usage'],elapsed_ms=result['elapsed_ms'],lean=g['version']))
            return result
        try:
            p.goto(url);p.wait_for_selector('.tile');p.evaluate('document.fonts.ready');shot('home')
            ok('Upload button and three examples',p.locator('[data-act=upload]').count()==1 and p.locator('.tile').count()==3)
            click('upload');shot('dialog')
            for file in ['incident.json','events.csv','metric.csv']:
                with p.expect_download() as dl:p.locator('a[href="/sample/'+file+'"]').click()
                ok('Download '+file,dl.value.path().read_bytes()==(SAMPLES/file).read_bytes())
            for file,data in [('unsupported.zip',b'abc'),('bad.json',b'{"id":"xx",'),('empty.csv',b''),('large.log',b'a'*1048577)]:
                p.locator('#incident-file').set_input_files(dict(name=file,mimeType='text/plain',buffer=data))
                p.wait_for_selector('#input-error:visible')
                ok('Invalid '+file,p.locator('#investigate-file').is_disabled())
            raw=(SAMPLES/'incident.json').read_bytes()
            # Different identifiers and a different column ensure no hidden dependency on a demo case.
            raw=raw.replace(b'scanned_at',b'loaded_at').replace(b'scan-projection',b'west-inbound').replace(b'morning-sort',b'run-gamma')
            p.locator('#incident-file').set_input_files(dict(name='confidential_operator_name.json',mimeType='application/json',buffer=raw))
            preview();shot('preview')
            x=submit()
            d=x['report'];usage=d['usage']
            ok('Uploaded record determined cause',d['workflow23']['diagnosis']=='schema_mismatch' and x['receipt']['signal']['component']=='west-inbound' and 'loaded_at' in p.locator('.lead').inner_text())
            ok('Evidence bound to original bytes',x['receipt']['source_sha256']==hashlib.sha256(raw).hexdigest() and 'confidential_operator_name' not in json.dumps(x))
            ok('Dory selected a bound citation on CPU',usage['gpu_layers']==0 and usage['inference_calls']==1 and usage['tokens']>0 and d['dory_review']['status']=='selected' and d['studio_gate']['advice_supported'])
            ok('Eligible for human review', x['review_ready'] and not x['decision'])
            shot('diagnosis')
            for tab in ['hypotheses','timeline','evidence','repair','review']:
                click('tab:'+tab)
                ok('Rendered '+tab, p.locator('.imported .two .panel').count()>=2)
                if tab=='hypotheses':shot('hypotheses')
                if tab=='evidence':
                    p.locator('.record').first.click()
                    ok('Inspected actual evidence','loaded_at' in p.locator('dialog pre').inner_text())
                    click('close')
                if tab=='repair':shot('repair')
            p.locator('#note').fill('Check the staging export first.')
            click('decide:approve');p.wait_for_selector('.done')
            ok('Read-only approval',p.evaluate("()=>current.decision.studio_authorization.authorized && !current.decision.applied"))
            for fmt in ['json','html','trace']:
                click('export')
                with p.expect_download() as dl:p.locator('#exports [data-export="'+fmt+'"]').click()
                raw=dl.value.path().read_text(encoding='utf8')
                ok('Exported '+fmt,'Check the staging export first.' in raw and x['receipt']['source_sha256'] in raw)
            p.reload();p.wait_for_selector('.tile');click('history');p.locator('.entry').first.click()
            ok('Restored uploaded revision',p.evaluate('()=>current.id')==x['id'])
            click('upload')
            p.evaluate("""text=>{const dt=new DataTransfer();dt.items.add(new File([text],"signal.csv",{type:"text/csv"}));
               document.querySelector("#drop").dispatchEvent(new DragEvent("drop",{bubbles:true,cancelable:true,dataTransfer:dt}));}""",(SAMPLES/'metric.csv').read_text())
            preview();m=submit();shot('metric')
            ok('Dragged metric flagged without authorizing a fix',m['receipt']['upload']['metric']['flagged'] and not m['review_ready'] and p.locator('.metric-panel').count()==1 and not m['receipt']['model_calls'])
            click('tab:review')
            ok('Missing evidence locks approval',p.locator('[data-act="decide:approve"]').is_disabled())
            click('upload');p.locator('#text-mode').click()
            p.select_option('#input-format','log');p.fill('#paste-data','worker timed out\nemail=employee@example.invalid\nsecret=never-store-this\n<script>bad()</script>')
            preview();log=submit();click('tab:evidence');shot('log')
            ok('Plain text handled conservatively',log['report']['verdict']=='insufficient_evidence' and not log['review_ready'] and not log['receipt']['model_calls'])
            ok('Sensitive lines excluded',all(t not in json.dumps(log) for t in ['employee@','never-store-this','<script>']))
            for width in (360,390,768,1024,1440):
                p.set_viewport_size(dict(width=width,height=845));click('upload')
                ok('Dialog fits '+str(width),p.evaluate('()=>document.querySelector("dialog").scrollWidth<=document.querySelector("dialog").clientWidth'))
                if width==390:shot('mobile')
                click('close')
                for tab in ['diagnosis','hypotheses','timeline','evidence','repair','review']:
                    click('tab:'+tab);ok(tab+' fits '+str(width),p.evaluate('()=>document.documentElement.scrollWidth<=innerWidth'))
            click('details');click('forget');p.click('#remove-upload');p.wait_for_selector('.entry')
            ok('Removed from local history',all(z['id']!=log['id'] for z in p.request.get(url+'/api/session').json()['runs']))
            ok('No page errors',not errors)
            ok('No outbound browser requests',not external)
            return dict(passed=len(checks),checks=checks,receipts=receipts,errors=errors,external=external)
        except Exception:
            shot('failure')
            if errors:print(errors,flush=True)
            print(p.locator('body').inner_text()[-700:],flush=True)
            raise
        finally:b.close()

if __name__=='__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('--port',type=int,default=8766);ap.add_argument('--chrome',required=True);ap.add_argument('--shots',type=Path)
    args=ap.parse_args()
    print(json.dumps(verify(args.port,args.chrome,args.shots),indent=2))
