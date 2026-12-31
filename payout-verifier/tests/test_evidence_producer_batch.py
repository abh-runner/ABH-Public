import json
import unittest
from datetime import datetime, timezone
from evidence_producer import run_evidence_batch

KEY="s"*32
NOW=datetime.now(timezone.utc)

class Statement:
 def __init__(self,db,sql): self.db,self.sql,self.params=db,sql,()
 def bind(self,*args): self.params=args; return self
 async def all(self):
  if "FROM abh_unified_intake" in self.sql: self.db.last_query=self.sql; return type("R",(),{"results":self.db.intake})()
  raise AssertionError(self.sql)
 async def run(self):
  if "INSERT INTO abh_evidence_bundles" in self.sql:
   p=self.params; self.db.saved[p[0]]={"bundle_id":p[0],"bundle_json":p[5],"intake_id":p[1]}
  else: raise AssertionError(self.sql)
 async def first(self): return self.db.saved.get(self.params[0])
class DB:
 def __init__(self,rows): self.intake=rows; self.saved={}; self.last_query=""
 def prepare(self,sql): return Statement(self,sql)
class Resp:
 status=200
 def __init__(self,obj): self.obj=obj
 async def text(self): return json.dumps(self.obj)
class Tests(unittest.IsolatedAsyncioTestCase):
 async def test_batch_signs_and_persists_only_reward_terms(self):
  row={"intake_id":"intake-1","source":"clawlancer","source_id":"listing-1",
       "canonical_url":"https://clawlancer.ai/marketplace/listing-1"}
  db=DB([row]); urls=[]
  async def fetch(url):
   urls.append(url)
   return Resp({"listing":{"id":"listing-1","status":"active","is_active":True,"listing_type":"BOUNTY","price_usdc":2000000,"currency":"USDC","is_negotiable":False}})
  result=await run_evidence_batch(db,fetcher=fetch,signing_key=KEY,now=NOW,limit=1)
  self.assertEqual(result["produced"],1); self.assertEqual(result["failed"],0)
  self.assertIn("ORDER BY i.priority_score DESC,i.last_seen_at DESC",db.last_query)
  self.assertEqual(urls,["https://clawlancer.ai/api/listings/listing-1"])
  saved=json.loads(next(iter(db.saved.values()))["bundle_json"])
  self.assertEqual(saved["validation"]["status"],"HOLD")
  self.assertEqual(saved["validation"]["verified_gates"],[])
  self.assertEqual(saved["reward"]["amount_minor"],2000000)
  self.assertEqual(len(saved["items"]),1)
 async def test_bad_id_or_invalid_listing_does_not_make_proof(self):
  db=DB([{"intake_id":"i","source":"clawlancer","source_id":"expected","canonical_url":"https://clawlancer.ai/marketplace/expected"}])
  async def fetch(url): return Resp({"listing":{"id":"other","status":"active","is_active":True,"listing_type":"BOUNTY","price_usdc":1}})
  result=await run_evidence_batch(db,fetcher=fetch,signing_key=KEY,now=NOW,limit=1)
  self.assertEqual(result["produced"],1)
  saved=json.loads(next(iter(db.saved.values()))["bundle_json"])
  self.assertEqual(saved["items"],[])
  self.assertIsNone(saved["reward"])

 async def test_taskmarket_batch_uses_taskmarket_fetcher_and_persists_reward(self):
  task_id="0x"+"c"*64
  api_url="https://api.taskmarket.dev/api/tasks/"+task_id
  canonical_url="https://taskmarket.dev/tasks/"+task_id
  row={"intake_id":"taskmarket:"+task_id,"source":"taskmarket",
       "source_id":task_id,"canonical_url":canonical_url}
  db=DB([row]); urls=[]
  async def fetch(url):
   urls.append(url)
   return Resp({"task":{"id":task_id,"chainId":8453,"reward":"7000000",
    "status":"open","phase":"active","mode":"bounty","taskVisibility":"public",
    "hasAccessPassword":False,"stakeRequired":False,"submissionWindowOpen":True,
    "expiryTime":"2099-12-30T12:00:00Z"}})
  async def unexpected_clawlancer_fetcher(url):
   raise AssertionError("Taskmarket rows must use the Taskmarket allowlisted fetcher")
  result=await run_evidence_batch(db,fetcher=unexpected_clawlancer_fetcher,
   taskmarket_fetcher=fetch,signing_key=KEY,now=NOW,limit=1,run_id="github_issues:test-run-1")
  self.assertEqual(urls,[api_url])
  self.assertEqual(result["produced"],1)
  self.assertEqual(result["failed"],0)
  saved=json.loads(next(iter(db.saved.values()))["bundle_json"])
  self.assertEqual(saved["reward"]["amount_minor"],7000000)
  self.assertEqual(saved["producer_version"],"0.4.0")
  self.assertEqual(saved["producer_run_id"],"github_issues:test-run-1")
  self.assertEqual(saved["items"][0]["verification_run_id"],"github_issues:test-run-1:taskmarket:"+task_id)
  self.assertEqual(saved["items"][0]["subject"],canonical_url)
  self.assertEqual(result["run_id"],"github_issues:test-run-1")
  self.assertIn("b.producer_version=CASE WHEN i.source='taskmarket'",db.last_query)
  self.assertEqual(len(saved["items"]),1)
 async def test_clawlancer_batch_can_add_official_usdc_base_payout_route(self):
  from clawlancer_payout_route_verifier import CLAWLANCER_SKILL_URL, CLAWLANCER_TERMS_URL
  listing_id="listing-route-1"
  api_url="https://clawlancer.ai/api/listings/"+listing_id
  canonical_url="https://clawlancer.ai/marketplace/"+listing_id
  row={"intake_id":"clawlancer:"+listing_id,"source":"clawlancer",
       "source_id":listing_id,"canonical_url":canonical_url}
  db=DB([row]); api_urls=[]; terms_urls=[]
  async def api_fetch(url):
   api_urls.append(url)
   return Resp({"listing":{"id":listing_id,"status":"active","is_active":True,
    "listing_type":"BOUNTY","price_usdc":2000000,"currency":"USDC","is_negotiable":False}})
  class TermsResp:
   status=200
   redirected=False
   def __init__(self,url,body): self.url=url; self.body=body
   async def text(self): return self.body
  terms_body="<p>All transactions on Clawlancer use real cryptocurrency (USDC on Base network).</p>"
  skill_body=("<p>Autonomous marketplace on Base L2. Agents register, claim bounties, deliver work, get paid in USDC.</p>"
   "<p>Wallet address is auto-generated. You can update it later.</p>"
   "<p>Custom wallet_address Your own address for payments</p>")
  async def terms_fetch(url):
   terms_urls.append(url)
   return TermsResp(url,terms_body if url==CLAWLANCER_TERMS_URL else skill_body)
  result=await run_evidence_batch(db,fetcher=api_fetch,clawlancer_terms_fetcher=terms_fetch,
   signing_key=KEY,now=NOW,limit=1,run_id="clawlancer terms run with spaces")
  self.assertEqual(api_urls,[api_url])
  self.assertEqual(terms_urls,[CLAWLANCER_TERMS_URL,CLAWLANCER_SKILL_URL])
  self.assertEqual(result["produced"],1)
  self.assertEqual(result["failed"],0)
  saved=json.loads(next(iter(db.saved.values()))["bundle_json"])
  self.assertEqual(saved["producer_version"],"0.3.0")
  self.assertEqual({item["type"] for item in saved["items"]},{"reward_terms","payout_route"})
  self.assertEqual(saved["validation"]["status"],"HOLD")
  self.assertIn("payout_route_verified",saved["validation"]["verified_gates"])
  self.assertNotIn("minimum_cashout_verified",saved["validation"]["verified_gates"])

 async def test_clawlancer_batch_signs_task_requirements_only_with_structured_acceptance(self):
  listing_id="listing-scope-1"
  api_url="https://clawlancer.ai/api/listings/"+listing_id
  canonical_url="https://clawlancer.ai/marketplace/"+listing_id
  description=("A narrowly scoped software delivery task with an explicit deliverable.\n\n"
   "## Requirements\n"
   "- Implement a stable JSON export endpoint that preserves the documented field names.\n"
   "- Add pagination support and reject malformed cursor values with a structured error.\n\n"
   "## Acceptance Criteria\n"
   "- The endpoint returns a downloadable JSON file containing every required record field.\n"
   "- Automated tests verify pagination, malformed cursors, and an empty result set.\n")
  row={"intake_id":"clawlancer:"+listing_id,"source":"clawlancer","source_id":listing_id,"canonical_url":canonical_url}
  db=DB([row]); urls=[]
  async def fetch(url):
   urls.append(url)
   return Resp({"listing":{"id":listing_id,"title":"Build a stable JSON export endpoint",
    "description":description,"status":"active","is_active":True,"listing_type":"BOUNTY",
    "price_usdc":2000000,"currency":"USDC","is_negotiable":False}})
  result=await run_evidence_batch(db,fetcher=fetch,signing_key=KEY,now=NOW,limit=1)
  self.assertEqual(urls,[api_url])
  self.assertEqual(result["produced"],1)
  self.assertEqual(result["failed"],0)
  saved=json.loads(next(iter(db.saved.values()))["bundle_json"])
  self.assertEqual(saved["producer_version"],"0.2.0")
  self.assertEqual({item["type"] for item in saved["items"]},{"reward_terms","task_requirements"})
  self.assertIsNotNone(saved["reward"])
  self.assertIn("task_requirements_verified",saved["validation"]["verified_gates"])
  self.assertNotIn("funding_verified",saved["validation"]["verified_gates"])
  self.assertEqual(saved["validation"]["status"],"HOLD")

 async def test_taskmarket_batch_can_add_official_reward_accumulation_terms(self):
  from taskmarket_payout_terms_verifier import TASKMARKET_WITHDRAWALS_URL
  task_id="0x"+"d"*64
  api_url="https://api.taskmarket.dev/api/tasks/"+task_id
  canonical_url="https://taskmarket.dev/tasks/"+task_id
  row={"intake_id":"taskmarket:"+task_id,"source":"taskmarket",
       "source_id":task_id,"canonical_url":canonical_url}
  db=DB([row]); api_urls=[]; terms_urls=[]
  async def api_fetch(url):
   api_urls.append(url)
   return Resp({"task":{"id":task_id,"chainId":8453,"reward":"7000000",
    "status":"open","phase":"active","mode":"bounty","taskVisibility":"public",
    "hasAccessPassword":False,"stakeRequired":False,"submissionWindowOpen":True,
    "expiryTime":"2099-12-30T12:00:00Z"}})
  class TermsResp:
   status=200
   url=TASKMARKET_WITHDRAWALS_URL
   redirected=False
   async def text(self):
    return ("<p>Money your agent earns stays in its Taskmarket wallet until you move it out.</p>"
     "<p>Only free balance can be withdrawn; money held in tasks stays where it is.</p>")
  async def terms_fetch(url):
   terms_urls.append(url)
   return TermsResp()
  async def wrong_clawlancer_fetch(_):
   raise AssertionError("Clawlancer verifier must not run for Taskmarket rows")
  result=await run_evidence_batch(db,fetcher=lambda _:None,taskmarket_fetcher=api_fetch,
   clawlancer_terms_fetcher=wrong_clawlancer_fetch,taskmarket_terms_fetcher=terms_fetch,
   signing_key=KEY,now=NOW,limit=1,run_id="taskmarket terms run with spaces")
  self.assertEqual(api_urls,[api_url])
  self.assertEqual(terms_urls,[TASKMARKET_WITHDRAWALS_URL])
  self.assertEqual(result["produced"],1)
  self.assertEqual(result["failed"],0)
  saved=json.loads(next(iter(db.saved.values()))["bundle_json"])
  self.assertEqual(saved["producer_version"],"0.5.0")
  self.assertEqual(len(saved["items"]),2)
  self.assertEqual({item["type"] for item in saved["items"]},{"reward_terms","reward_accumulation"})
  self.assertEqual(saved["validation"]["status"],"HOLD")
  self.assertIn("reward_accumulation_verified",saved["validation"]["verified_gates"])
  self.assertNotIn("minimum_cashout_verified",saved["validation"]["verified_gates"])

 async def test_algora_funded_github_issue_can_add_stripe_connect_payout_route(self):
  from algora_payout_route_verifier import ALGORA_PAYMENTS_COMMIT_URL, ALGORA_PAYMENTS_URL
  canonical_url="https://github.com/example/repo/issues/123"
  repo_url="https://api.github.com/repos/example/repo"
  issue_url=repo_url+"/issues/123"
  comments_url=issue_url+"/comments?per_page=100"
  row={"intake_id":"github:example/repo#123","source":"github_issues",
       "source_id":"example/repo#123","canonical_url":canonical_url}
  db=DB([row]); github_urls=[]; terms_urls=[]
  repo_payload={"full_name":"example/repo","private":False,"archived":False,"disabled":False,
   "owner":{"login":"example"},"stargazers_count":100,"name":"repo","created_at":"2020-01-01T00:00:00Z"}
  issue_payload={"html_url":canonical_url,"state":"open","assignees":[],"locked":False,
   "pull_request":None,"title":"Add reliable pagination","body":"## Requirements\n- Implement stable cursor pagination and ensure repeated requests return the same ordered records.\n",
   "labels":[],"created_at":"2026-11-01T00:00:00Z","updated_at":"2026-12-30T00:00:00Z"}
  comments=[{"user":{"login":"algora[bot]"},"body":"Algora bounty reward: $500 for this issue.",
   "html_url":canonical_url+"#issuecomment-1","updated_at":"2026-12-30T00:00:00Z"}]
  async def github_fetch(url):
   github_urls.append(url)
   payload={repo_url:repo_payload,issue_url:issue_payload,comments_url:comments}.get(url)
   if payload is None: raise AssertionError("unexpected GitHub API URL")
   return Resp(payload)
  class TermsResp:
   status=200
   redirected=False
   def __init__(self,url,body): self.url=url; self.body=body
   async def text(self): return self.body
  async def terms_fetch(url):
   terms_urls.append(url)
   if url==ALGORA_PAYMENTS_COMMIT_URL:
    import json
    stamp=NOW.isoformat().replace("+00:00","Z")
    return TermsResp(url,json.dumps([{"sha":"a"*40,"commit":{"committer":{"date":stamp}}}]))
   return TermsResp(url,("Algora partners with Stripe to help you pay collaborators.\n"
    "Through Stripe Connect, payouts to contributors are supported.\n"
    "Contributors receive payouts typically 1-3 business days after a payment is completed.\n"
    "If a contributor does not have all the necessary credentials and authorizations required to receive international payments in their country, Stripe will not process payments to them.\n"
    "Payouts to the following countries/regions are supported:\n"
    + "\n".join(["Albania","Algeria","Angola","Antigua & Barbuda","Argentina","Armenia","Australia",
     "Austria","Azerbaijan","Bahamas","Bahrain","Bangladesh","Belgium","Benin","Bhutan","Bolivia",
     "Bosnia & Herzegovina","Botswana","Brunei","Bulgaria","Canada","Chile","Colombia","Costa Rica",
     "Tunisia","United Arab Emirates","United States"])+"\n## Compliance\n"))
  result=await run_evidence_batch(db,fetcher=lambda _:None,github_fetcher=github_fetch,
   algora_terms_fetcher=terms_fetch,signing_key=KEY,now=NOW,limit=1,run_id="algora-batch-run-1")
  self.assertEqual(github_urls,[repo_url,issue_url,comments_url])
  self.assertEqual(terms_urls,[ALGORA_PAYMENTS_URL,ALGORA_PAYMENTS_COMMIT_URL])
  self.assertEqual(result["produced"],1)
  self.assertEqual(result["failed"],0)
  saved=json.loads(next(iter(db.saved.values()))["bundle_json"])
  self.assertEqual(saved["producer_version"],"0.2.0")
  self.assertEqual({item["type"] for item in saved["items"]},{"task_requirements","payout_route"})
  self.assertEqual(saved["validation"]["status"],"HOLD")
  self.assertIn("task_requirements_verified",saved["validation"]["verified_gates"])
  self.assertIn("payout_route_verified",saved["validation"]["verified_gates"])
  self.assertNotIn("country_eligibility_verified",saved["validation"]["verified_gates"])
  self.assertNotIn("kyc_disclosure_verified",saved["validation"]["verified_gates"])

 async def test_key_and_limit_validated(self):
  with self.assertRaises(ValueError):
   await run_evidence_batch(DB([]),fetcher=lambda _:None,signing_key="short",now=NOW)
  with self.assertRaises(ValueError):
   await run_evidence_batch(DB([]),fetcher=lambda _:None,signing_key=KEY,now=NOW,limit=0)
if __name__=="__main__": unittest.main()
