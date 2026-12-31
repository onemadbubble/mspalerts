const $=id=>document.getElementById(id);
const SITE=location.origin+"/";
const root=document.documentElement;
if(localStorage.getItem("theme"))root.dataset.theme=localStorage.getItem("theme");
document.addEventListener("click",async e=>{
  if(e.target.id==="theme"){root.dataset.theme=root.dataset.theme==="dark"?"light":"dark";localStorage.setItem("theme",root.dataset.theme)}
  const b=e.target.closest("[data-copy]");
  if(b){const v=b.dataset.copy.startsWith("#")?$(b.dataset.copy.slice(1)).value:b.dataset.copy,t=b.textContent;
    try{await navigator.clipboard.writeText(v)}catch{}
    b.textContent="Copied";setTimeout(()=>b.textContent=t,1500)}
});
// Replace a failed logo image with the vendor's initial
document.addEventListener("error",e=>{const i=e.target;if(i.tagName==="IMG"&&i.dataset.letter){i.replaceWith(document.createTextNode(i.dataset.letter))}},true);

const esc=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const safe=u=>/^https?:\/\//i.test(u)?u:"#";
const fmt=d=>d?new Date(d).toLocaleDateString("en-GB",{day:"numeric",month:"short",year:"numeric"}):"Undated";
const slug=n=>n.toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-|-$/g,"");
const feedUrl=file=>SITE+file;
const vendorFeed=n=>"feeds/"+slug(n)+".xml";
const groupFeed=g=>"feeds/group-"+slug(g)+".xml";
const DAY=864e5, EARLIER_DAYS=14;

function logo(name,domains){
  const d=(domains||{})[name],l=esc(name[0].toUpperCase());
  return`<span class="lg">${d?`<img src="https://www.google.com/s2/favicons?domain=${encodeURIComponent(d)}&sz=64" alt="" loading="lazy" data-letter="${l}">`:l}</span>`;
}
function state(i){
  const d=i.published||i.first_seen;
  if(d && Date.now()-new Date(d)>EARLIER_DAYS*DAY)return["earlier","Earlier"];
  const t=(i.title+" "+i.summary).toLowerCase();
  if(i.source==="Known exploited"||/exploit|in the wild|zero-day|0-day/.test(t))return["active","Exploited"];
  return["crit","Critical"];
}
function vendorStats(items){
  const m=new Map();
  for(const i of items)for(const v of(i.matched||[])){
    const k=v.toLowerCase(),[s]=state(i),r=m.get(k)||{name:v,count:0,rank:3};
    r.count++;r.rank=Math.min(r.rank,{active:0,crit:1,earlier:2}[s]);m.set(k,r);
  }
  return m;
}
const STATE_L=["active","crit","earlier"],STATE_T=["Exploited","Critical","Earlier"];
function statusHtml(r){
  return r?`<span class="state ${STATE_L[r.rank]}">${STATE_T[r.rank]}</span><small>${r.count} alert${r.count>1?"s":""} in the last 30 days</small>`
    :`<span class="state clear">All clear</span><small>No critical alerts in the last 30 days</small>`;
}
function loadData(){
  return Promise.all([
    fetch("incidents.json",{cache:"no-cache"}).then(r=>r.json()).catch(()=>({items:[]})),
    fetch("config.json",{cache:"no-cache"}).then(r=>r.json()).catch(()=>({}))
  ]).then(([d,cfg])=>({items:(Array.isArray(d)?d:(d.items||[])).filter(i=>!i.outage_only),updated:Array.isArray(d)?null:d.updated,cfg}));
}
