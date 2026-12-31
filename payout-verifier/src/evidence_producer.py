"""Bounded evidence bundle producer (listing reward evidence only).
No funding, escrow, policy, scope, capability, canonical or payout-route claims.
"""
from __future__ import annotations
import hashlib, json, re, uuid
from datetime import datetime, timezone, timedelta
from typing import Any
from urllib.parse import quote, urlencode, urlsplit
from clawlancer_reward_adapter import clawlancer_listing_to_bundle
from evidence_attestation import sign_evidence_item
from intake_evidence_verifier import validate_evidence_bundle
from github_task_requirements_verifier import has_task_requirements, verify_github_task_requirements
from taskmarket_payout_terms_verifier import verify_taskmarket_reward_accumulation
from clawlancer_payout_route_verifier import verify_clawlancer_payout_route
from clawlancer_task_requirements_verifier import verify_clawlancer_task_requirements
from algora_payout_route_verifier import verify_algora_payout_route
from autonomous_bounty_hunter.open_task_verifier import verify_github_bounty_issue
PRODUCER_VERSION="0.1.0"
CLAWLANCER_PRODUCER_VERSION="0.2.0"
CLAWLANCER_TERMS_PRODUCER_VERSION="0.3.0"
CLAWLANCER_ORIGIN="https://clawlancer.ai"
MAX_BATCH=25
GITHUB_ISSUES_PRODUCER_VERSION="0.1.0"
GITHUB_ISSUES_ALGORA_PRODUCER_VERSION="0.2.0"
MAX_GITHUB_RESPONSE_BYTES=1_000_000

def build_signed_clawlancer_bundle(listing_payload: Any, *, http_status: int, api_url: str,
 listing_id: str, canonical_url: str, signing_key: str|bytes,
 observed_at: datetime|None=None, run_id: str|None=None)->dict[str,Any]:
 secret=signing_key.encode("utf-8") if isinstance(signing_key,str) else signing_key
 if not isinstance(secret,bytes) or len(secret)<32: raise ValueError("attestation_key_must_be_at_least_32_bytes")
 observed=observed_at or datetime.now(timezone.utc)
 if observed.tzinfo is None or observed.utcoffset() is None: raise ValueError("observed_at_must_be_timezone_aware")
 stamp=observed.astimezone(timezone.utc).isoformat()
 result=clawlancer_listing_to_bundle(listing_payload,http_status=http_status,api_url=api_url,
 run_id=run_id or str(uuid.uuid4()),observed_at=stamp,expected_listing_id=listing_id,subject=canonical_url)
 items=[sign_evidence_item(item,signing_key) for item in result.get("items",[])]
 issues=list(result.get("issues",[]))
 source_hash=hashlib.sha256(canonical_url.encode("utf-8")).hexdigest()[:12]
 run_hash=hashlib.sha256((run_id or str(uuid.uuid4())).encode("utf-8")).hexdigest()[:16]
 try:
  requirements=verify_clawlancer_task_requirements(
   listing_payload,listing_id=listing_id,canonical_url=canonical_url,api_url=api_url,
   verification_run_id=f"clawlancer-req-{source_hash}-{run_hash}",
   signing_key=signing_key,now=observed)
 except ValueError:
  requirements={"status":"HOLD","reason":"clawlancer_task_requirements_source_invalid","evidence_item":None}
 if isinstance(requirements.get("evidence_item"),dict):
  items.append(requirements["evidence_item"])
 else:
  issues.append("clawlancer_task_requirements_unverified")
 bundle={"items":items,"reward":result.get("reward"),"producer_version":CLAWLANCER_PRODUCER_VERSION,
 "produced_at":stamp,"issues":issues}
 verdict=validate_evidence_bundle(bundle,expected_subject=canonical_url,now=observed,attestation_key=signing_key)
 bundle["validation"]={"status":verdict["status"],"verified_gates":verdict["verified_gates"],"issues":verdict["issues"]}
 return bundle


async def build_signed_github_task_requirements_bundle(fetcher:Any,*,repository:str,issue_number:int,
 canonical_url:str,signing_key:str|bytes,observed_at:datetime|None=None,
 run_id:str|None=None,algora_terms_fetcher:Any|None=None)->dict[str,Any]:
 """Fetch only official GitHub API records and sign source-bound task requirements.

 The injected fetcher must perform read-only GET requests and return a response
 with integer status and async text(). No issue writes or repository checkout occur.
 """
 secret=signing_key.encode("utf-8") if isinstance(signing_key,str) else signing_key
 if not isinstance(secret,bytes) or len(secret)<32:
  raise ValueError("attestation_key_must_be_at_least_32_bytes")
 observed=observed_at or datetime.now(timezone.utc)
 if observed.tzinfo is None or observed.utcoffset() is None:
  raise ValueError("observed_at_must_be_timezone_aware")
 observed=observed.astimezone(timezone.utc); stamp=observed.isoformat()
 if not isinstance(repository,str) or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",repository):
  raise ValueError("github_repository_invalid")
 if isinstance(issue_number,bool) or not isinstance(issue_number,int) or issue_number<1:
  raise ValueError("github_issue_number_invalid")
 if run_id is not None and (not isinstance(run_id,str) or not run_id.strip()):
  raise ValueError("github_run_id_invalid")
 owner,name=repository.split("/",1)
 if owner in {".",".."} or name in {".",".."}: raise ValueError("github_repository_invalid")
 expected_canonical=f"https://github.com/{repository}/issues/{issue_number}"
 if canonical_url!=expected_canonical: raise ValueError("github_canonical_url_mismatch")
 base=f"https://api.github.com/repos/{quote(owner,safe='')}/{quote(name,safe='')}"
 repo_url=base; issue_url=base+f"/issues/{issue_number}"
 comments_url=issue_url+"/comments?"+urlencode({"per_page":100})
 cache={}
 async def fetch_payload(url:str)->Any:
  parsed=urlsplit(url)
  if parsed.scheme!="https" or parsed.hostname!="api.github.com" or parsed.port is not None or parsed.username or parsed.password or parsed.fragment:
   raise ValueError("github_api_host_rejected")
  response=await fetcher(url)
  status=getattr(response,"status",None)
  if getattr(response,"redirected",False): raise RuntimeError("github_api_redirect_rejected")
  response_url=getattr(response,"url",None)
  if response_url is not None:
   if not isinstance(response_url,str): raise RuntimeError("github_api_final_url_invalid")
   final_parsed=urlsplit(response_url)
   if final_parsed.scheme!="https" or final_parsed.hostname!="api.github.com" or final_parsed.port is not None or final_parsed.username or final_parsed.password or final_parsed.fragment:
    raise RuntimeError("github_api_final_host_rejected")
  if isinstance(status,bool) or not isinstance(status,int) or status!=200:
   raise RuntimeError("github_api_http_status_invalid")
  text_method=getattr(response,"text",None)
  if not callable(text_method): raise RuntimeError("github_api_response_text_unavailable")
  raw=await text_method()
  if not isinstance(raw,str) or len(raw.encode("utf-8"))>MAX_GITHUB_RESPONSE_BYTES:
   raise RuntimeError("github_api_response_too_large_or_invalid")
  try: payload=json.loads(raw)
  except (TypeError,ValueError,json.JSONDecodeError) as exc:
   raise RuntimeError("github_api_json_invalid") from exc
  cache[url]=payload
  return payload
 repo_payload=await fetch_payload(repo_url)
 issue_payload=await fetch_payload(issue_url)
 comments_payload=[]
 if not isinstance(issue_payload,dict) or not has_task_requirements(issue_payload.get("body")) or algora_terms_fetcher is not None:
  comments_payload=await fetch_payload(comments_url)
 def cached_fetch(url:str)->Any:
  if url not in cache: raise RuntimeError("github_verifier_requested_uncached_url")
  return cache[url]
 evidence=verify_github_task_requirements(
  cached_fetch,repository=repository,issue_number=issue_number,
  canonical_url=canonical_url,verification_run_id=run_id or str(uuid.uuid4()),
  attestation_key=signing_key,now=observed,
 )
 item=evidence.get("evidence_item") if evidence.get("status")=="VERIFIED" else None
 items=[item] if isinstance(item,dict) else []
 issues=[] if isinstance(item,dict) else [str(evidence.get("reason","github_task_requirements_unverified"))]
 producer_version=GITHUB_ISSUES_ALGORA_PRODUCER_VERSION if algora_terms_fetcher is not None else GITHUB_ISSUES_PRODUCER_VERSION
 if algora_terms_fetcher is not None:
  candidate=verify_github_bounty_issue(issue_payload,comments_payload,repo_payload,now=observed)
  requirements=candidate.get("requirements") if isinstance(candidate,dict) else None
  if (isinstance(candidate,dict) and candidate.get("availability")=="OPEN_UNCLAIMED"
      and candidate.get("funder_platform")=="algora"
      and isinstance(candidate.get("reward"),dict)
      and isinstance(requirements,dict) and requirements.get("status")=="VERIFIED"):
   source_hash=hashlib.sha256(canonical_url.encode("utf-8")).hexdigest()[:12]
   run_hash=hashlib.sha256((run_id or str(uuid.uuid4())).encode("utf-8")).hexdigest()[:16]
   route=await verify_algora_payout_route(
    algora_terms_fetcher,canonical_url=canonical_url,
    verification_run_id=f"algora-payout-{source_hash}-{run_hash}",
    signing_key=signing_key,now=observed)
   if isinstance(route.get("evidence_item"),dict):
    items.append(route["evidence_item"])
   else:
    issues.append("algora_payout_route_unverified")
 bundle={"items":items,"reward":None,"producer_version":producer_version,
  "produced_at":stamp,"issues":issues}
 verdict=validate_evidence_bundle(bundle,expected_subject=canonical_url,now=observed,attestation_key=signing_key)
 bundle["validation"]={"status":verdict["status"],"verified_gates":verdict["verified_gates"],"issues":verdict["issues"]}
 return bundle


async def persist_evidence_bundle(database:Any,*,intake_id:str,source:str,source_id:str,
 canonical_url:str,bundle:dict[str,Any],produced_at:datetime|None=None)->dict[str,Any]:
 if not all(isinstance(v,str) and v.strip() for v in (intake_id,source,source_id,canonical_url)):
  raise ValueError("evidence_bundle_identity_required")
 observed=produced_at or datetime.now(timezone.utc)
 if observed.tzinfo is None or observed.utcoffset() is None: raise ValueError("produced_at_must_be_timezone_aware")
 stamp=observed.astimezone(timezone.utc).isoformat(); bundle_id=str(uuid.uuid4())
 encoded=json.dumps(bundle,sort_keys=True,separators=(",",":"),ensure_ascii=False)
 await database.prepare("""INSERT INTO abh_evidence_bundles
 (bundle_id,intake_id,source,source_id,canonical_url,bundle_json,produced_at,producer_version)
 VALUES(?,?,?,?,?,?,?,?)""").bind(bundle_id,intake_id,source,source_id,canonical_url,encoded,stamp,
 str(bundle.get("producer_version",PRODUCER_VERSION))).run()
 row=await database.prepare("SELECT bundle_id,bundle_json FROM abh_evidence_bundles WHERE bundle_id=? LIMIT 1").bind(bundle_id).first()
 if not isinstance(row,dict) or row.get("bundle_id")!=bundle_id or row.get("bundle_json")!=encoded:
  raise RuntimeError("evidence_bundle_readback_mismatch")
 return {"status":"VERIFIED","bundle_id":bundle_id,"intake_id":intake_id,"produced_at":stamp,
 "item_count":len(bundle.get("items",[]))}

async def run_evidence_batch(database:Any,*,fetcher:Any,signing_key:str|bytes,
 clawlancer_terms_fetcher:Any|None=None,taskmarket_fetcher:Any|None=None,taskmarket_terms_fetcher:Any|None=None,
 github_fetcher:Any|None=None,algora_terms_fetcher:Any|None=None,
 now:datetime|None=None,limit:int=5,run_id:str|None=None)->dict[str,Any]:
 if isinstance(limit,bool) or not isinstance(limit,int) or not 1<=limit<=MAX_BATCH: raise ValueError("evidence_batch_limit_invalid")
 if not signing_key or len(signing_key)<32: raise ValueError("evidence_signing_key_missing_or_weak")
 observed=now or datetime.now(timezone.utc)
 if observed.tzinfo is None or observed.utcoffset() is None: raise ValueError("now_must_be_timezone_aware")
 if run_id is not None and (not isinstance(run_id,str) or not run_id.strip()): raise ValueError("evidence_batch_run_id_invalid")
 batch_run_id=run_id or ("abh-evidence-batch-"+uuid.uuid4().hex)
 clawlancer_producer_version=(CLAWLANCER_TERMS_PRODUCER_VERSION if clawlancer_terms_fetcher is not None else CLAWLANCER_PRODUCER_VERSION)
 taskmarket_producer_version=(TASKMARKET_TERMS_PRODUCER_VERSION if taskmarket_terms_fetcher is not None else TASKMARKET_PRODUCER_VERSION)
 github_issues_producer_version=(GITHUB_ISSUES_ALGORA_PRODUCER_VERSION if algora_terms_fetcher is not None else GITHUB_ISSUES_PRODUCER_VERSION)
 cutoff=(observed.astimezone(timezone.utc)-timedelta(hours=12)).isoformat()
 source_filter="'clawlancer','taskmarket','github_issues'" if github_fetcher is not None else "'clawlancer','taskmarket'"
 q=await database.prepare(f"""SELECT i.intake_id,i.source,i.source_id,i.canonical_url
 FROM abh_unified_intake i WHERE i.source IN ({source_filter}) AND i.queue_status IN ('QUEUED','HOLD')
 AND NOT EXISTS(SELECT 1 FROM abh_evidence_bundles b WHERE b.intake_id=i.intake_id AND b.produced_at>=?
 AND b.producer_version=CASE WHEN i.source='taskmarket' THEN ? WHEN i.source='github_issues' THEN ? ELSE ? END)
 ORDER BY i.priority_score DESC,i.last_seen_at DESC LIMIT ?""").bind(cutoff,taskmarket_producer_version,github_issues_producer_version,clawlancer_producer_version,limit).all()
 rows=getattr(q,"results",None)
 if not isinstance(rows,list): raise RuntimeError("evidence_batch_query_invalid")
 produced=[]; failed=0
 for row in rows:
  if not isinstance(row,dict): failed+=1; continue
  source,lid,iid,url=row.get("source"),row.get("source_id"),row.get("intake_id"),row.get("canonical_url")
  if not isinstance(source,str) or source not in {"clawlancer","taskmarket","github_issues"} or not all(isinstance(v,str) and v.strip() for v in (lid,iid,url)):
   failed+=1; continue
  if source=="clawlancer":
   api_url=f"{CLAWLANCER_ORIGIN}/api/listings/{quote(lid,safe='')}"
  elif source=="taskmarket":
   api_url=f"{TASKMARKET_ORIGIN}/api/tasks/{quote(lid,safe='')}"
  else:
   api_url=""
  try:
   if source=="github_issues":
    github_match=re.fullmatch(r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)#([1-9][0-9]{0,11})",lid)
    if not github_match: raise ValueError("github_source_id_invalid")
    github_repository=github_match.group(1); github_issue_number=int(github_match.group(2))
    api_url=f"https://api.github.com/repos/{quote(github_repository.split('/')[0],safe='')}/{quote(github_repository.split('/')[1],safe='')}/issues/{github_issue_number}"
   source_fetcher=fetcher if source=="clawlancer" else taskmarket_fetcher if source=="taskmarket" else github_fetcher
   if source_fetcher is None:
    raise RuntimeError(f"{source}_evidence_fetcher_unavailable")
   if source=="github_issues":
    source_hash=hashlib.sha256(lid.encode("utf-8")).hexdigest()[:12]
    bundle=await build_signed_github_task_requirements_bundle(
     source_fetcher,repository=github_repository,issue_number=github_issue_number,
     canonical_url=url,signing_key=signing_key,observed_at=observed,
     run_id=f"{batch_run_id}:github:{source_hash}",algora_terms_fetcher=algora_terms_fetcher)
   else:
    response=await source_fetcher(api_url); payload=json.loads(await response.text())
   if source=="clawlancer":
    bundle=build_signed_clawlancer_bundle(payload,http_status=int(response.status),api_url=api_url,
    listing_id=lid,canonical_url=url,signing_key=signing_key,observed_at=observed,run_id=f"{batch_run_id}:{source}:{lid}")
    if clawlancer_terms_fetcher is not None:
     source_hash=hashlib.sha256(lid.encode("utf-8")).hexdigest()[:12]
     run_hash=hashlib.sha256(batch_run_id.encode("utf-8")).hexdigest()[:16]
     route=await verify_clawlancer_payout_route(
      clawlancer_terms_fetcher,canonical_url=url,
      verification_run_id=f"clawlancer-payout-{source_hash}-{run_hash}",
      signing_key=signing_key,now=observed)
     if isinstance(route.get("evidence_item"),dict):
      bundle["items"].append(route["evidence_item"])
     else:
      bundle.setdefault("issues",[]).append("clawlancer_payout_route_unverified")
     bundle["producer_version"]=clawlancer_producer_version
     checked=validate_evidence_bundle(bundle,expected_subject=url,now=observed,attestation_key=signing_key)
     bundle["validation"]={"status":checked["status"],"verified_gates":checked["verified_gates"],
      "issues":checked["issues"]}
   elif source=="taskmarket":
    bundle=build_signed_taskmarket_bundle(payload,http_status=int(response.status),api_url=api_url,
    task_id=lid,canonical_url=url,signing_key=signing_key,observed_at=observed,run_id=f"{batch_run_id}:{source}:{lid}")
    if taskmarket_terms_fetcher is not None:
     source_hash=hashlib.sha256(lid.encode("utf-8")).hexdigest()[:12]
     run_hash=hashlib.sha256(batch_run_id.encode("utf-8")).hexdigest()[:16]
     terms=await verify_taskmarket_reward_accumulation(
      taskmarket_terms_fetcher,canonical_url=url,
      verification_run_id=f"taskmarket-terms-{source_hash}-{run_hash}",
      signing_key=signing_key,now=observed)
     if isinstance(terms.get("evidence_item"),dict):
      bundle["items"].append(terms["evidence_item"])
     else:
      bundle.setdefault("issues",[]).append("taskmarket_reward_accumulation_unverified")
     bundle["producer_version"]=taskmarket_producer_version
     checked=validate_evidence_bundle(bundle,expected_subject=url,now=observed,attestation_key=signing_key)
     bundle["validation"]={"status":checked["status"],"verified_gates":checked["verified_gates"],
      "issues":checked["issues"]}
  except (ValueError,TypeError,RuntimeError,OSError,json.JSONDecodeError) as exc:
   # Persist a sanitized HOLD attempt so a transient bad row cannot monopolize
   # every bounded batch. Never store exception messages, URLs, or credentials.
   failed+=1
   bundle={"items":[],"reward":None,"producer_version":clawlancer_producer_version if source=="clawlancer" else taskmarket_producer_version if source=="taskmarket" else github_issues_producer_version if source=="github_issues" else PRODUCER_VERSION,
    "produced_at":observed.astimezone(timezone.utc).isoformat(),
    "issues":[f"producer_attempt_failed:{type(exc).__name__}"],"producer_run_id":batch_run_id,
    "validation":{"status":"HOLD","verified_gates":[],"issues":["producer_attempt_failed"]}}
   try:
    saved=await persist_evidence_bundle(database,intake_id=iid,source=source,source_id=lid,
     canonical_url=url,bundle=bundle,produced_at=observed)
    produced.append({**saved,"validation":"HOLD","attempt_failed":True})
   except (ValueError,TypeError,RuntimeError,OSError):
    # Database failures cannot be recorded here; they are surfaced in failed.
    pass
   continue
  bundle["producer_run_id"]=batch_run_id
  try:
   saved=await persist_evidence_bundle(database,intake_id=iid,source=source,source_id=lid,
   canonical_url=url,bundle=bundle,produced_at=observed)
   produced.append({**saved,"validation":bundle.get("validation",{}).get("status")})
  except (ValueError,TypeError,RuntimeError,OSError):
   failed+=1
 return {"status":"VERIFIED" if failed==0 else "PARTIAL","run_id":batch_run_id,"examined":len(rows),
 "produced":len(produced),"failed":failed,"bundles":produced,"external_actions":False}


TASKMARKET_ORIGIN="https://api.taskmarket.dev"
TASKMARKET_WEB_ORIGIN="https://taskmarket.dev"
TASKMARKET_CHAIN_ID=8453
TASKMARKET_PRODUCER_VERSION="0.4.0"
TASKMARKET_TERMS_PRODUCER_VERSION="0.5.0"
TASKMARKET_NETWORKS={
 8453: {"currency":"USDC"},
 4217: {"currency":"OUSD"},
}

def _taskmarket_live_validation_issues(*,http_status:int,api_url:str,canonical_url:str,
 task:Any,task_id:str,network:dict[str,str]|None,expiry_dt:datetime|None,
 amount:Any,observed:datetime)->list[str]:
 """Return safe, field-level reason codes without weakening any reward gate."""
 issues=[]
 expected_api_url=f"{TASKMARKET_ORIGIN}/api/tasks/{quote(task_id,safe='')}"
 expected_canonical_url=f"{TASKMARKET_WEB_ORIGIN}/tasks/{quote(task_id,safe='')}"
 if http_status!=200: issues.append("taskmarket_http_status_invalid")
 if api_url!=expected_api_url: issues.append("taskmarket_api_url_mismatch")
 if canonical_url!=expected_canonical_url: issues.append("taskmarket_canonical_url_mismatch")
 if not isinstance(task,dict):
  issues.append("taskmarket_task_payload_missing")
  return issues
 if str(task.get("id","")).lower()!=task_id.lower(): issues.append("taskmarket_task_identity_mismatch")
 if network is None: issues.append("taskmarket_chain_unsupported")
 if task.get("status")!="open": issues.append("taskmarket_status_not_open")
 if task.get("phase")!="active": issues.append("taskmarket_phase_not_active")
 if task.get("mode")!="bounty": issues.append("taskmarket_mode_not_bounty")
 if task.get("taskVisibility")!="public": issues.append("taskmarket_task_not_public")
 if task.get("hasAccessPassword") is not False: issues.append("taskmarket_access_password_not_explicitly_disabled")
 if task.get("stakeRequired") is not False: issues.append("taskmarket_stake_not_explicitly_disabled")
 if task.get("submissionWindowOpen") is not True: issues.append("taskmarket_submission_window_not_open")
 if expiry_dt is None: issues.append("taskmarket_expiry_invalid")
 elif expiry_dt<=observed: issues.append("taskmarket_expiry_not_future")
 if not (isinstance(amount,int) and not isinstance(amount,bool) and 0<amount<=10**12):
  issues.append("taskmarket_reward_invalid")
 return issues


def build_signed_taskmarket_bundle(task_payload: Any, *, http_status: int, api_url: str,
 task_id: str, canonical_url: str, signing_key: str|bytes,
 observed_at: datetime|None=None, run_id: str|None=None)->dict[str,Any]:
 """Sign Taskmarket reward terms only after a fresh exact-ID public bounty check.

 This does not prove escrow, funding, eligibility, platform policy or payout.
 """
 secret=signing_key.encode("utf-8") if isinstance(signing_key,str) else signing_key
 if not isinstance(secret,bytes) or len(secret)<32:
  raise ValueError("attestation_key_must_be_at_least_32_bytes")
 observed=observed_at or datetime.now(timezone.utc)
 if observed.tzinfo is None or observed.utcoffset() is None:
  raise ValueError("observed_at_must_be_timezone_aware")
 observed=observed.astimezone(timezone.utc)
 stamp=observed.isoformat()
 if not isinstance(task_id,str) or len(task_id)!=66 or not task_id.startswith("0x") or not all(ch in "0123456789abcdefABCDEF" for ch in task_id[2:]):
  raise ValueError("taskmarket_task_id_invalid")
 if run_id is not None and (not isinstance(run_id,str) or not run_id.strip()):
  raise ValueError("taskmarket_run_id_invalid")
 expected_api_url=f"{TASKMARKET_ORIGIN}/api/tasks/{quote(task_id,safe='')}"
 task=task_payload.get("task",task_payload) if isinstance(task_payload,dict) else None
 amount=task.get("reward") if isinstance(task,dict) else None
 chain_id=task.get("chainId") if isinstance(task,dict) else None
 network=TASKMARKET_NETWORKS.get(chain_id) if isinstance(chain_id,int) and not isinstance(chain_id,bool) else None
 if isinstance(amount,str) and amount.isascii() and amount.isdecimal() and len(amount)<=13:
  amount=int(amount)
 expiry=task.get("expiryTime") if isinstance(task,dict) else None
 expiry_dt=None
 if isinstance(expiry,str):
  try:
   expiry_dt=datetime.fromisoformat(expiry.replace("Z","+00:00"))
   if expiry_dt.tzinfo is None or expiry_dt.utcoffset() is None:
    expiry_dt=None
   else:
    expiry_dt=expiry_dt.astimezone(timezone.utc)
  except (TypeError,ValueError,OverflowError):
   expiry_dt=None
 issues=_taskmarket_live_validation_issues(http_status=http_status,api_url=api_url,
  canonical_url=canonical_url,task=task,task_id=task_id,network=network,
  expiry_dt=expiry_dt,amount=amount,observed=observed)
 if issues:
  bundle={"items":[],"reward":None,"producer_version":TASKMARKET_PRODUCER_VERSION,
   "produced_at":stamp,"issues":issues}
 else:
  item={"type":"reward_terms","verifier":"marketplace_reward_verifier",
   "verification_run_id":run_id or str(uuid.uuid4()),"url":api_url,
   "observed_at":stamp,"verified":True,"subject":canonical_url,
   "amount_minor":amount,"currency":network["currency"],"minor_unit_scale":6,"chain_id":chain_id}
  bundle={"items":[sign_evidence_item(item,signing_key)],
   "reward":{"amount_minor":amount,"currency":network["currency"],"minor_unit_scale":6,"chain_id":chain_id,
    "source_listing_id":task_id},
   "producer_version":TASKMARKET_PRODUCER_VERSION,"produced_at":stamp,
   "issues":["taskmarket_reward_metadata_does_not_prove_escrow_or_payout"]}
 verdict=validate_evidence_bundle(bundle,expected_subject=canonical_url,now=observed,attestation_key=signing_key)
 bundle["validation"]={"status":"VERIFIED" if verdict["reward_verified"] else "HOLD",
  "reward_verified":verdict["reward_verified"],"verified_gates":verdict["verified_gates"],
  "issues":verdict["issues"]}
 return bundle
