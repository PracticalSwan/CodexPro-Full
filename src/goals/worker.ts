import fs from "node:fs";
import path from "node:path";
import { GoalStore } from "./store.js";
import { GoalScheduler, type GoalTaskExecutor } from "./scheduler.js";
import { createGoalTaskExecutor } from "./runner.js";
import { boundedGoalError } from "./types.js";

function arg(name:string):string{
  const index=process.argv.indexOf(name); const value=index>=0?process.argv[index+1]:undefined;
  if(!value) throw new Error(`${name} is required.`); return value;
}

async function main():Promise<void>{
  const goalDir=arg("--goal-dir"), goalId=arg("--goal-id");
  const store=new GoalStore({baseDir:goalDir});
  const goal=await store.require(goalId);
  // Initialize only inside an admitted task. A contender that never owns the
  // scheduler must not execute or record initialization failures.
  let executor: Promise<GoalTaskExecutor> | undefined;
  const scheduler=new GoalScheduler(store,async(current,task)=>{
    executor ??= store.readRuntime(goalId).then(config=>createGoalTaskExecutor(config,store,current));
    return (await executor)(current,task);
  },{maxWorkers:goal.maxWorkers});
  await scheduler.runUntilBoundary(goalId);
}

main().catch(error=>{
  // Only the owning scheduler may write a failure to the Goal record, so a
  // startup failure (before any claim) is recorded durably beside the runtime
  // record instead: an invisible detached-worker death would otherwise leave
  // the Goal running forever with no evidence.
  const goalDir=process.argv[process.argv.indexOf("--goal-dir")+1];
  const goalId=process.argv[process.argv.indexOf("--goal-id")+1];
  if(goalDir&&goalId){
    try{
      fs.mkdirSync(path.join(goalDir,"runtime"),{recursive:true});
      fs.writeFileSync(path.join(goalDir,"runtime",`${goalId}.worker-error.json`),
        JSON.stringify({at:new Date().toISOString(),error:boundedGoalError(error)}),{encoding:"utf8",mode:0o600});
    }catch{ /* evidence is best-effort; the exit code still signals failure */ }
  }
  console.error(boundedGoalError(error));
  process.exitCode=1;
});
