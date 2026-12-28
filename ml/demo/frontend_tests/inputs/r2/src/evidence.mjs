import {scopeKey,evidenceRows} from './model.mjs';
// Provider method: loadPage({scope,cursor,signal}) -> local normalized bounded page.
// Opaque cursors and scope binding belong to the adapter/host, not authorization here.
export class EvidenceController {
  #provider;#notify;#generation=0;#abort;#scope;#key;#cursor=null;#back=[];#busy=false;#state={status:'unavailable',rows:[],next:null,canPrevious:false};#disposed=false;
  constructor(provider,notify=()=>{}){if(typeof provider?.loadPage!=='function')throw new TypeError('Provider required');this.#provider=provider;this.#notify=notify}
  get state(){return structuredClone(this.#state)}
  #emit(status,rows=[],next=null,reason=null){this.#state={status,rows,next,reason,canPrevious:this.#back.length>0,canNext:status==='ready'&&next!==null};this.#notify(this.state)}
  async select(scope){if(this.#disposed)return false;const key=scopeKey(scope);this.#generation++;this.#abort?.abort();this.#scope=structuredClone(scope);this.#key=key;this.#cursor=null;this.#back=[];this.#busy=false;return this.#load(null,[])}
  clear(){if(this.#disposed)return;this.#generation++;this.#abort?.abort();this.#scope=null;this.#key=null;this.#cursor=null;this.#back=[];this.#busy=false;this.#emit('unavailable')}
  dispose(){this.clear();this.#disposed=true}
  next(){if(this.#busy||!this.#state.canNext)return Promise.resolve(false);return this.#load(this.#state.next,[...this.#back,this.#cursor])}
  previous(){if(this.#busy||!this.#back.length)return Promise.resolve(false);return this.#load(this.#back.at(-1),this.#back.slice(0,-1))}
  retry(){if(this.#busy||this.#state.status!=='error')return Promise.resolve(false);return this.#load(this.#cursor,this.#back)}
  async #load(cursor,back){
    if(!this.#scope||this.#disposed||this.#busy)return false;
    const generation=++this.#generation,key=this.#key,scope=structuredClone(this.#scope);
    this.#abort?.abort();const ctl=new AbortController();this.#abort=ctl;this.#busy=true;
    this.#cursor=cursor;this.#back=back;this.#emit('loading');
    try{
      const page=await this.#provider.loadPage({scope,cursor,signal:ctl.signal});
      if(generation!==this.#generation||this.#disposed||key!==this.#key)return false;
      if(page?.scopeKey!==key||page.cursor!==cursor)throw new Error('Mismatched scope or page');
      if(!['ready','empty','unavailable','excluded'].includes(page.status))throw new Error('Unsupported page status');
      const rows=evidenceRows(page.rows,scope.captureId,page.after??0);
      if(page.status!=='ready'&&rows.length)throw new Error('Invalid non-ready page');
      if(page.status==='ready'&&!rows.length)throw new Error('Empty ready page');
      const next=page.next??null;
      if(next!==null&&(typeof next!=='string'||!next||next.length>8192||next===cursor||back.includes(next)||page.status!=='ready'))throw new Error('Invalid continuation');
      this.#emit(page.status,rows,next,typeof page.reason==='string'?page.reason:null);return true;
    }catch(e){if(generation!==this.#generation||this.#disposed)return false;this.#emit('error',[],null,'Evidence request failed. Retry to reload this page.');return false}
    finally{if(generation===this.#generation)this.#busy=false}
  }
}
