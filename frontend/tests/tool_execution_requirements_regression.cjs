const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {pathToFileURL} = require('node:url');
const parser = require('@babel/parser');

(async () => {
  const helpers = await import(pathToFileURL(path.join(__dirname,'../src/toolExecution.mjs')));
  const outcomes = await import(pathToFileURL(path.join(__dirname,'../src/toolOutcome.js')));
  assert.match(helpers.userToolRestriction('masscan'), /administrator/);
  assert.equal(helpers.userToolRestriction('nmap'), '');
  for (const tool of ['hydra','john']) assert(helpers.credentialInputRequirement(tool));
  const source = fs.readFileSync(path.join(__dirname,'../src/App.jsx'),'utf8');
  const tree = parser.parse(source,{sourceType:'module',plugins:['jsx']});
  function find(name, node=tree) {
    if (!node || typeof node !== 'object') return null;
    if (node.type==='VariableDeclarator' && node.id?.name===name) return node.init;
    for (const [key,value] of Object.entries(node)) {
      if (['start','end','loc','extra'].includes(key)) continue;
      for (const child of Array.isArray(value) ? value : [value]) {
        if (child && typeof child==='object') {const match=find(name,child);if(match)return match;}
      }
    }
    return null;
  }
  const snippet=name=>{const node=find(name);assert(node,name);return source.slice(node.start,node.end);};
  async function launch(selectedTools) {
    const state={};
    const setters = ['ToolStatuses','Message','ScanResult','VaptRunId','VaptRunStartedAt','VaptRunTools',
      'VaptRunResults','VaptRunRedirected','GenericToolJobs','Status','Loading','HydraJobId','HydraResult',
      'HydraProgress','HydraStage','JohnJobId','JohnResult','JohnProgress','JohnStage'];
    const calls=[];
    const context={...helpers,...outcomes,selectedTools,targetUrl:'https://synthetic.invalid',
      URL,Date,Math,localStorage:{getItem:()=> 'synthetic-token'},
      axios:{post:async(...args)=>{calls.push(args);throw new Error('Unexpected execution request');}}};
    for (const name of setters) context['set'+name] = value => {
      state[name]=typeof value==='function'?value(state[name]||{}):value;
    };
    context.markToolInputRequired=vm.runInNewContext(`(${snippet('markToolInputRequired')})`,context);
    await vm.runInNewContext(`(${snippet('handlePrepareTools')})`,context)();
    return {state,calls};
  }
  for (const selected of [['hydra'],['john'],['hydra','john']]) {
    const {state,calls}=await launch(selected);
    assert.equal(calls.length,0,'URL-only form must not send credential execution requests');
    assert.equal(state.Loading,false,'Input-only selection must finish loading');
    assert.equal(state.Status,'Input Required');
    for(const tool of selected) {
      assert.equal(state.ToolStatuses[tool],'Input Required');
      assert.equal(state.VaptRunResults[tool].status,'input_required');
      assert(state.VaptRunResults[tool].message);
    }
  }
  const denied=await launch(['masscan','hydra']);
  assert.equal(denied.calls.length,0);
  assert.match(denied.state.Message,/administrator/);
  assert.equal(denied.state.Loading,false);
  const input=outcomes.getToolOutcome({status:'input_required'});
  assert.equal(helpers.combinedOutcomeStatus([input,input]),'input_required');
  assert.equal(helpers.combinedOutcomeStatus([outcomes.getToolOutcome({status:'completed'}),input]),'completed_with_errors');
  assert.equal(helpers.combinedOutcomeStatus([outcomes.getToolOutcome({status:'running'}),input]),'running');

  // Execute the real coordinator callback to check input-only and mixed runs.
  for (const result of [{status:'input_required'},{status:'completed'}]) {
    const start=source.indexOf('  useEffect(() => {\n    // ZAP has its own dedicated progress/result lifecycle.');
    const end=source.indexOf('  const markToolInputRequired',start);
    assert(start>=0&&end>start);
    let effect,tick; const state={};
    const set=name=>value=>{state[name]=value;};
    vm.runInNewContext(source.slice(start,end),{...helpers,...outcomes,
      vaptRunId:'fixture-run',vaptRunStartedAt:Date.now()-1000,vaptRunRedirected:false,
      vaptRunTools:['hydra','dig'],vaptRunResults:{hydra:{status:'input_required'},dig:result},
      toolStatuses:{},genericToolJobs:{},targetUrl:'https://synthetic.invalid',Date,
      useEffect:callback=>{effect=callback;},window:{setInterval:callback=>{tick=callback;return 1;},clearInterval:()=>{}},
      setVaptRunRedirected:set('redirected'),setLoading:set('loading'),setStatus:set('status'),
      setMessage:set('message'),setScanResult:set('scan'),onViewMultiToolResults:set('opened')});
    effect();tick();
    assert.equal(state.loading,false);
    assert.equal(state.scan.status,result.status==='completed'?'completed_with_errors':'input_required');
  }
  assert(!source.includes('username: "hydratest"'));
  assert(!source.includes('/tmp/hydra-passwords.txt'));
  assert(!source.includes('/tmp/soc-john-hashes.txt'));
  assert(source.includes('["Tools Selected", tools.length'));
  console.log('PASS: normal-user Masscan launch blocked; URL-only credential selection sends no execution request; required inputs stay visible and mixed/input-only runs finish correctly.');
})().catch(error=>{console.error(error);process.exitCode=1;});
