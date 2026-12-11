import assert from "node:assert/strict";
import {mkdtemp,readFile,writeFile,rm} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join,resolve} from "node:path";
import {spawn,spawnSync} from "node:child_process";
import {buildRustSourcePackages} from "./rust_source_packages.mjs";
import {authorEvidencePath,launchAuthorBrowser} from "./author_browser.mjs";
const repo=resolve(import.meta.dirname,".."),cli=resolve(process.argv[2]??"dist/author-cli");
const root=await mkdtemp(join(tmpdir(),"redevplugin-author-consumer-"));
const version=(await readFile(join(repo,"VERSION"),"utf8")).trim();
const run=(cmd,args,cwd=repo)=>{const result=spawnSync(cmd,args,{cwd,encoding:"utf8",timeout:600000,env:{...process.env,CARGO_TARGET_DIR:join(repo,"target/author-consumer"),...cargoEnvironment}});assert.equal(result.status,0,result.stdout+result.stderr);return result.stdout};
let child,browser,logs="",exit,candidateCrates;
const cargoEnvironment = {};
const stop=async()=>{if(child&&child.exitCode===null){child.kill("SIGINT");const result=await Promise.race([exit,new Promise((_,reject)=>{const timer=setTimeout(()=>reject(new Error("dev did not stop")),10000);timer.unref()})]);assert.equal(result,0,logs)}};
const start=async(project,state)=>{logs="";child=spawn(cli,["dev",project,"--state",state,"--manual"],{stdio:["ignore","pipe","pipe"]});child.stdout.on("data",data=>logs+=data);child.stderr.on("data",data=>logs+=data);exit=new Promise(done=>child.once("exit",done));let url;for(let i=0;i<200;i++){url=logs.match(/Preview: (http:\/\/localhost:\d+\/#[a-f0-9]+)/u)?.[1];if(url)return url;if(child.exitCode!==null)throw new Error(logs);await new Promise(done=>setTimeout(done,100))}throw new Error("No preview URL: "+logs)};
try{
 const tarballs=["contracts","ui"].map(name=>run(process.execPath,["scripts/build_redevplugin_"+name+"_package.mjs",version,root]).trim());
 const evidence=[];
 candidateCrates = await buildRustSourcePackages();
 Object.assign(cargoEnvironment,{CARGO_HOME:candidateCrates.cargoHome,CARGO_NET_OFFLINE:"true"});
 for(const template of ["web","data","files","monitor","worker"]){
  const project=join(root,template),begin=performance.now();
  run(cli,["init","dev-example-"+template,"Consumer "+template,project,"--template",template]);
  // Consume actual package archives through npm; never add source aliases.
  run("npm",["install","--no-save","--no-audit","--no-fund","--prefer-offline",...tarballs],project);
  run(cli,["doctor",project]);
  const report=JSON.parse(run(cli,["test",project]));
  assert.equal(report.ok,true);assert.equal(report.stages.find(stage=>stage.name==="typecheck").status,"passed");
  assert.ok(report.commands.some(command=>command.arguments.join(" ")==="npm test"));
  if(template==="web"){
   const manifest=JSON.parse(await readFile(join(project,"manifest.json"),"utf8"));
   assert.deepEqual(manifest.workers,[]);assert.deepEqual(manifest.methods,[]);assert.deepEqual(manifest.intents,[]);
  }
  evidence.push({template,install_build_test_ms:Math.round(performance.now()-begin),stages:report.stages});
 }
 browser=await launchAuthorBrowser();
 const webProject=join(root,"web"),webState=join(root,"web-state"),webURL=await start(webProject,webState);
 let page=await browser.newPage();let methodRequests=0;
 page.on("request",request=>{if(new URL(request.url()).pathname.endsWith("/_redevplugin/api/plugins/surfaces/methods"))methodRequests++});
 await page.goto(webURL);let webFrame=page.frameLocator("#stage > iframe");
 await webFrame.getByRole("heading",{name:"Consumer web"}).waitFor({timeout:30000});
 await page.waitForFunction(()=>document.querySelector("#action-tools")?.hasAttribute("hidden")&&document.querySelector("#resources")?.hasAttribute("hidden"));
 await webFrame.getByText("Ready",{exact:true}).waitFor({timeout:10000});
 await webFrame.getByLabel("Message",{exact:true}).fill("Local browser interaction");
 await webFrame.getByRole("button",{name:"Preview",exact:true}).click();
 await webFrame.getByText("Local browser interaction",{exact:true}).waitFor();
 await page.waitForTimeout(1500);assert.equal(methodRequests,0,"action-free Web preview must not start a methods receiver");
 const webStatus=await page.evaluate(async()=>await(await fetch("/dev/status")).json());
 assert.equal(webStatus.mode,"web");assert.equal(webStatus.error,"");
 evidence.push({web_preview:"ready",idle_method_requests:methodRequests,worker_runtime_required:false});
 await page.close();await stop();
 const project=join(root,"data"),state=join(root,"state"),url=await start(project,state);
 page=await browser.newPage();await page.goto(url);
 let frame=page.frameLocator("#stage > iframe");await frame.getByText("Ready",{exact:true}).waitFor({timeout:30000});
 await page.waitForFunction(()=>!document.querySelector("#action-tools")?.hasAttribute("hidden")&&!document.querySelector("#resources")?.hasAttribute("hidden"));
 await frame.getByLabel("Document",{exact:true}).fill("persisted across restart");
 await frame.getByRole("button",{name:"Save",exact:true}).click();await frame.getByText("Saved",{exact:true}).waitFor();
 await frame.getByLabel("Document",{exact:true}).fill("unsaved draft survives candidate");
 const oldFrame=await page.locator("#stage > iframe").elementHandle();
 const sourcePath=join(project,"ui/src/app.ts"),source=await readFile(sourcePath,"utf8"),editAt=performance.now();
 await writeFile(sourcePath,source.replaceAll("Consumer data","Updated consumer"));
 await page.getByRole("button",{name:"Apply update",exact:true}).waitFor({timeout:30000});
 evidence.push({candidate_ready_ms:Math.round(performance.now()-editAt)});
 assert.equal(await oldFrame.evaluate(frame=>frame.isConnected),true);
 assert.equal(await frame.getByLabel("Document",{exact:true}).inputValue(),"unsaved draft survives candidate");
 await page.getByRole("button",{name:"Apply update",exact:true}).click();
 assert.equal(await page.locator("#stage > iframe").evaluate(frame=>getComputedStyle(frame).pointerEvents),"none");
 // Register before clicking and bound the native close/focus observation so a
 // failed cancellation reports state instead of hanging the complete gate.
 await page.locator("#confirmation").evaluate(dialog=>{
  dialog.dataset.cancelSettled="false";
  dialog.addEventListener("close",()=>{dialog.dataset.cancelSettled="true"},{once:true});
 });
 await page.getByRole("button",{name:"Cancel",exact:true}).click();
 await page.waitForFunction(()=>document.querySelector("#confirmation")?.dataset.cancelSettled==="true",{},{timeout:10000});
 assert.equal(await page.locator("#confirmation").evaluate(dialog=>dialog.open),false);
 assert.equal(await page.locator("#stage > iframe").evaluate(frame=>getComputedStyle(frame).pointerEvents),"auto");
 assert.equal(await frame.getByLabel("Document",{exact:true}).inputValue(),"unsaved draft survives candidate");
 await page.getByRole("button",{name:"Apply update",exact:true}).click();await page.getByRole("button",{name:"Approve action",exact:true}).click();
 await frame.getByRole("heading",{name:"Updated consumer"}).waitFor({timeout:30000});await frame.getByText("Ready",{exact:true}).waitFor();
 assert.equal(await frame.getByLabel("Document",{exact:true}).inputValue(),"persisted across restart");
 assert.equal(await oldFrame.evaluate(frame=>frame.isConnected),false);
 const stableFrame=await page.locator("#stage > iframe").elementHandle();
 await writeFile(sourcePath,source+'\nconst rejectedType: number = "invalid";\n');
 await page.getByText("Build failed. Showing the last valid preview.",{exact:true}).waitFor({timeout:30000});
 assert.equal(await stableFrame.evaluate(frame=>frame.isConnected),true);
 await writeFile(sourcePath,source.replaceAll("Consumer data","Updated consumer"));
 await page.close();await stop();
 const nextURL=await start(project,state);page=await browser.newPage();await page.goto(nextURL);
 frame=page.frameLocator("#stage > iframe");await frame.getByText("Ready",{exact:true}).waitFor({timeout:30000});
 assert.equal(await frame.getByLabel("Document",{exact:true}).inputValue(),"persisted across restart");
 await page.waitForFunction(async()=>!(await(await fetch("/dev/status")).json()).building);
 await page.getByText("Development data",{exact:true}).click();
 const beforeReset=await page.locator("#stage > iframe").elementHandle();
 await page.getByRole("button",{name:"Reset development data",exact:true}).click();
 await page.getByRole("button",{name:"Approve action",exact:true}).click();
 await page.waitForFunction(async()=>{const state=await(await fetch("/dev/status")).json();return !state.building && state.generation>1});
 await page.waitForFunction(frame=>!frame.isConnected,beforeReset);
 await frame.getByText("Ready",{exact:true}).waitFor({timeout:30000});
 assert.equal(await frame.getByLabel("Document",{exact:true}).inputValue(),"");
 const current=await page.evaluate(async()=>await(await fetch("/dev/status")).json());
 assert.equal((await fetch(new URL(nextURL).origin+"/dev/status")).status,403);
 assert.equal(current.persistent,true);
 await page.screenshot({path:authorEvidencePath("author-consumer-preview.png"),fullPage:true});
 console.log(JSON.stringify({schema_version:"redevplugin.author-consumer-evidence.v1",platform_version:version,evidence,acceptance:["five original template builds and tests","action-free pure Web preview without Worker runtime or idle method receiver","packed npm consumer","manual draft preservation","cancel application","fresh authority after apply","typecheck failure retention","data after process restart"]},null,2));
} catch(error){
 const diagnostics=await browser?.contexts()[0]?.pages()[0]?.evaluate(()=>({confirmation:document.querySelector("#confirmation")?.textContent,open:document.querySelector("#confirmation")?.open,active:document.activeElement?.outerHTML})).catch(()=>undefined);
 throw new Error(String(error)+"\n"+JSON.stringify(diagnostics)+"\n"+logs,{cause:error});
}
finally{if(browser)await browser.close();try{await stop()}finally{if(child&&child.exitCode===null)child.kill("SIGKILL");candidateCrates?.cleanup();await rm(root,{recursive:true,force:true})}}
