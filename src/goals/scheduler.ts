import type { GoalRecord, GoalTask } from "./types.js";
import type { GoalStore } from "./store.js";
import type { SafetyAdvisory } from "../fullAccessSafety.js";
import { assertGoalProposal, boundedGoalError } from "./types.js";

export interface GoalTaskExecution { ok: boolean; summary: string; operationId?: string; durationMs?: number; exitCode?: number | null; safetyAdvisories?: SafetyAdvisory[]; }
export type GoalTaskExecutor = (goal: GoalRecord, task: GoalTask) => Promise<GoalTaskExecution>;
export interface GoalSchedulerOptions { maxWorkers?: number; sleep?: (ms: number) => Promise<void>; }
// A paused Goal keeps its worker for resume; polling backs off to this ceiling so an idle pause costs nothing.
const PAUSED_POLL_MIN_MS = 100, PAUSED_POLL_MAX_MS = 1_000;

export class GoalScheduler {
  private readonly maxWorkers: number;
  private readonly sleep: (ms: number) => Promise<void>;
  private pauseDelayMs = PAUSED_POLL_MIN_MS;
  constructor(private readonly store: GoalStore, private readonly executeTask: GoalTaskExecutor, options: GoalSchedulerOptions = {}) {
    this.maxWorkers=Math.max(1,Math.min(8,Math.floor(options.maxWorkers??4)));
    this.sleep = options.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
  }

  async runUntilBoundary(goalId: string): Promise<GoalRecord> {
    const claim=await this.store.acquireScheduler(goalId);
    // Every write is gated on the scheduler claim, so a worker whose claim was replaced while
    // a task ran can never record its late result over the execution that superseded it.
    const owned=():Promise<void>=>claim.assertOwned();
    try {
      const goal=await this.runOwned(goalId,owned);
      await claim();
      return goal;
    } catch (error) {
      // Record failures only while the original claim is still held. Never
      // overwrite a successor or relabel an already terminal Goal.
      await this.store.update(goalId,record=>{
        if(record.state==="running"||record.state==="paused"){
          record.state="failed";
          record.error=boundedGoalError(error);
        }
        return record;
      },owned).catch(()=>undefined);
      // The original error stays primary; an uncertain claim is retained.
      await claim().catch(()=>undefined);
      throw error;
    }
  }

  private async runOwned(goalId: string, owned: () => Promise<void>): Promise<GoalRecord> {
    {
      let goal=await this.store.update(goalId,(record)=>{
        if (!["approved","running","paused"].includes(record.state)) throw new Error(`Goal cannot start from state ${record.state}.`);
        assertGoalProposal(record);
        if (record.tasks.some((task)=>task.state==="running")) {
          record.state="failed"; record.error="Previous Goal worker exited while a task was running; task was not duplicated.";
          for(const task of record.tasks) if(task.state==="running") task.state="failed";
          return record;
        }
        if(record.state==="approved") { record.control="run"; record.state="running"; }
        else if(record.state==="running") { record.control="run"; }
        return record;
      },owned);
      if(goal.state==="failed") return goal;
      while(true) {
        goal=await this.store.require(goalId);
        if(goal.control==="cancel"||goal.state==="canceled") return this.cancelPending(goalId,owned);
        if(goal.control==="pause"||goal.state==="paused") {
          // The record is written once on entry; polling a paused Goal never rewrites it.
          if(goal.state!=="paused") goal=await this.store.update(goalId,(r)=>{r.state="paused";return r;},owned);
          const delayMs=this.pauseDelayMs;
          this.pauseDelayMs=Math.min(this.pauseDelayMs*2,PAUSED_POLL_MAX_MS);
          await this.sleep(delayMs); continue;
        }
        this.pauseDelayMs=PAUSED_POLL_MIN_MS;
        const failed=goal.tasks.filter((task)=>task.state==="failed");
        if(failed.length) return this.failGoal(goalId,`Task failed: ${failed[0].id}`,owned);
        if(goal.tasks.every((task)=>task.state==="succeeded")) return this.store.update(goalId,(r)=>{ if(r.control==="run") r.state="awaiting_review"; return r; },owned);
        const succeeded=new Set(goal.tasks.filter((task)=>task.state==="succeeded").map((task)=>task.id));
        const ready=goal.tasks.filter((task)=>task.state==="pending"&&task.dependsOn.every((dep)=>succeeded.has(dep))).slice(0,Math.min(this.maxWorkers,goal.maxWorkers));
        if(!ready.length) return this.failGoal(goalId,"No dependency-ready tasks remain; the Goal DAG cannot make progress.",owned);
        const readyIds=new Set(ready.map((task)=>task.id));
        const claimed=await this.store.update(goalId,(record)=>{
          if(record.control!=="run"||record.state!=="running") return record;
          assertGoalProposal(record);
          for(const task of record.tasks) if(readyIds.has(task.id)&&task.state==="pending") task.state="running";
          return record;
        },owned);
        if(claimed.control!=="run"||claimed.state!=="running") continue;
        const claimedTasks=claimed.tasks.filter(task=>readyIds.has(task.id)&&task.state==="running");
        if(!claimedTasks.length) continue;
        const executions=await Promise.all(claimedTasks.map(async(task)=>{
          try { return { id:task.id, result:await this.executeTask(claimed,task) }; }
          catch(error) { return { id:task.id, error }; }
        }));
        await this.store.update(goalId,(record)=>{
          for(const execution of executions){
            const task=record.tasks.find((item)=>item.id===execution.id); if(!task) continue;
            // Preserve the outcome of each already admitted task even after cancel.
            if("error" in execution){ task.state="failed"; record.error=boundedGoalError(execution.error); continue; }
            const result=execution.result;
            task.operationId=result.operationId;
            task.verification={ok:result.ok,summary:result.summary.slice(0,480),...(result.durationMs!==undefined?{durationMs:result.durationMs}:{}),...(result.exitCode!==undefined?{exitCode:result.exitCode}:{}),...(result.safetyAdvisories?{safetyAdvisories:result.safetyAdvisories}:{})};
            task.state=result.ok?"succeeded":"failed";
            if(!result.ok) record.error=`Task failed: ${task.id}`;
          }
          if(record.control==="cancel"){
            record.state="canceled";
            for(const task of record.tasks) if(task.state==="pending"||task.state==="running") task.state="canceled";
          }
          return record;
        },owned);
      }
    }
  }

  private async cancelPending(goalId:string,owned:()=>Promise<void>):Promise<GoalRecord>{
    return this.store.update(goalId,(record)=>{
      record.control="cancel"; record.state="canceled";
      for(const task of record.tasks) if(task.state==="pending"||task.state==="running") task.state="canceled";
      return record;
    },owned);
  }

  private async failGoal(goalId:string,message:string,owned:()=>Promise<void>):Promise<GoalRecord>{
    return this.store.update(goalId,(record)=>{
      record.state="failed"; record.error=boundedGoalError(message);
      for(const task of record.tasks) if(task.state==="pending"||task.state==="running") task.state="canceled";
      return record;
    },owned);
  }
}
