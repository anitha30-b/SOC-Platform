// Actual failure handlers and finding states, with synthetic jobs only.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {pathToFileURL} = require('node:url');
const parser = require('@babel/parser');
const pending = () => new Promise(resolve => setImmediate(resolve));

(async () => {
  const {toolFailureRecord, toolFindingState} = await import(pathToFileURL(path.join(__dirname,'../src/toolFailure.mjs')));
  for (const name of ['Nuclei','OWASP ZAP']) {
    for (const status of ['failed','timeout','not_available','cancelled','completed_with_errors','running']) {
      const state = toolFindingState(name,{status,findings:[]},'Completed',[]);
      assert.equal(state.confirmedZero,false, `${name}: ${status} must not confirm zero findings`);
      assert(!state.message.includes('completed scan returned an empty'), status);
    }
    assert.equal(toolFindingState(name,{status:'completed',findings:[]},undefined,[]).confirmedZero,true);
    assert.equal(toolFindingState(name,null,'Completed',undefined).confirmedZero,false);
    assert.equal(toolFindingState(name,{status:'completed'},'Failed',[]).confirmedZero,false);
  }
  const error = {message:'Axios transport error',response:{status:503,data:{detail:'ZAP service unavailable'}},
    config:{headers:{Authorization:'Bearer private-fixture-token'}}};
  const diagnostic = toolFailureRecord(error,{tool:'owasp-zap',phase:'start'});
  assert.equal(diagnostic.error,'ZAP service unavailable');
  assert.equal(diagnostic.http_status,503);
  assert.equal(diagnostic.phase,'start');
  assert.equal(diagnostic.job_id,null);
  assert(!JSON.stringify(diagnostic).includes('private-fixture-token'));
  assert.equal(toolFailureRecord({response:{data:{detail:[{msg:'Invalid target',input:'private-fixture-value'}]}}},{tool:'nuclei'}).error,'Invalid target');
  assert(!toolFailureRecord({message:'Bearer private-fixture-value api_key=private-fixture-value'},{tool:'nuclei'}).error.includes('private-fixture-value'));

  const source = fs.readFileSync(path.join(__dirname,'../src/App.jsx'),'utf8');
  const tree = parser.parse(source,{sourceType:'module',plugins:['jsx']});
  function find(predicate, node = tree) {
    if (!node || typeof node !== 'object') return null;
    if (predicate(node)) return node;
    for (const [key,value] of Object.entries(node)) {
      if (['loc','start','end','extra'].includes(key)) continue;
      for (const child of Array.isArray(value) ? value : [value]) {
        if (!child || typeof child !== 'object') continue;
        const result = find(predicate,child);
        if (result) return result;
      }
    }
    return null;
  }
  const nodeText = node => source.slice(node.start,node.end);
  const fixture = () => {
    const state = {results:{}};
    const set = key => value => {state[key] = typeof value === 'function' ? value(state[key] || {}) : value;};
    return {state,context:{toolFailureRecord,console:{error:()=>{}},API_URL:'http://synthetic.invalid',targetUrl:'https://synthetic.invalid',
      setVaptRunResults:set('results'),setToolStatuses:set('statuses'),setMessage:set('message'),
      setStatus:set('status'),setLoading:set('loading'),setNucleiJobId:set('job'),
      setNucleiProgress:set('progress'),setNucleiStage:set('stage'),setZapScanId:set('job'),
      setZapStage:set('stage'),setZapProgress:set('progress'),nucleiJobId:'owned-nuclei-job',
      zapScanId:'owned-zap-job',vaptRunTools:['nuclei','owasp-zap'],failedCount:0,
      localStorage:{getItem:()=> 'fixture-token',removeItem:()=>{}},
      window:{setInterval:()=>1,clearInterval:()=>{},clearTimeout:()=>{}}}};
  };
  // Start-request failures must survive the later combined summary redirect.
  for (const [marker,id] of [['Nuclei execution error','nuclei'],['OWASP ZAP execution error','owasp-zap']]) {
    const node = find(node => node.type === 'CatchClause' && nodeText(node.body).includes(`console.error("${marker}`));
    assert(node,marker);
    const {state,context} = fixture();
    vm.runInNewContext(`(function(err) ${nodeText(node.body)})`,context)(error);
    assert.equal(state.results[id].error,'ZAP service unavailable');
    assert.equal(state.results[id].http_status,503);
  }
  const finish = find(node => node.type === 'VariableDeclarator' && node.id?.name === 'finishNucleiJob');
  const n = fixture();
  vm.runInNewContext(`(${nodeText(finish.init)})`,n.context)({status:'failed',job_id:'owned-nuclei-job',error:'Synthetic scanner failure',result:{status:'failed',findings:[{name:'Partial finding'}]}});
  assert.equal(n.state.results.nuclei.error,'Synthetic scanner failure');
  assert.equal(n.state.results.nuclei.job_id,'owned-nuclei-job');
  assert.equal(n.state.results.nuclei.nuclei.findings.length,1,'Retain partial native findings on failure');

  const zap = find(node => node.type === 'CallExpression' && node.callee?.name === 'useEffect' &&
    node.arguments[0]?.type === 'ArrowFunctionExpression' && nodeText(node.arguments[0]).includes('OWASP ZAP progress error'));
  const z = fixture();
  z.context.console.error = (...values) => {z.state.diagnostic = values.map(value => value?.message || String(value));};
  z.context.axios = {get:async()=>({data:{status:100,state:'failed',error:'Synthetic daemon failure',result:{findings:[{title:'Partial finding'}]}}})};
  const cleanup = vm.runInNewContext(`(${nodeText(zap.arguments[0])})`,z.context)();
  await pending();await pending();cleanup();
  assert(z.state.results['owasp-zap'], JSON.stringify(z.state));
  assert.equal(z.state.results['owasp-zap'].error,'Synthetic daemon failure');
  assert.equal(z.state.results['owasp-zap'].job_id,'owned-zap-job');
  assert.equal(z.state.results['owasp-zap'].findings.length,1);

  const page = source.slice(source.indexOf('function MultiToolResultsPage('),source.indexOf('\nfunction NmapResultsPage('));
  assert(!page.includes('The native Nuclei execution completed without returning findings.'));
  assert(page.includes('renderFindingNotice(nucleiFindingState)'));
  assert(page.includes('renderFindingNotice(zapFindingState)'));
  assert(page.includes('nucleiCountsAvailable ? nucleiFindings.length : "—"'));
  console.log('PASS: failed/partial/missing scans cannot claim a clean zero-findings result; Nuclei/ZAP start and native job errors remain available without Axios credentials.');
})().catch(error => {console.error(error);process.exitCode=1;});
