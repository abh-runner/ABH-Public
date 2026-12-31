import sqlite3
import unittest
from datetime import datetime, timezone, timedelta

from autonomous_bounty_hunter.skill_registry import SkillRegistry


class SkillRegistryTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:")
        self.db.row_factory=sqlite3.Row
        self.skills=SkillRegistry(self.db)

    def tearDown(self):
        self.db.close()

    def create_skill(self, **kwargs):
        defaults=dict(name="public-web-research",version="1.0.0",
            description="Safe public research workflow.",
            steps=["Search primary sources","Read official pages","Record evidence"],
            tags=["research","browser"],source_urls=["https://docs.example/guide"],
            last_validated_at=datetime.now(timezone.utc),
            expires_at=datetime.now(timezone.utc)+timedelta(days=14))
        defaults.update(kwargs)
        return self.skills.save_skill(**defaults)

    def test_skill_save_and_retrieve_versioned_metadata(self):
        skill=self.create_skill()
        self.assertEqual(skill["status"],"ACTIVE")
        self.assertEqual(skill["version"],"1.0.0")
        self.assertEqual(skill["source_urls"],["https://docs.example/guide"])
        self.assertIn("research",skill["tags"])

    def test_version_is_distinct_and_deterministic(self):
        one=self.create_skill()
        two=self.create_skill(version="1.1.0",steps=["Updated workflow"])
        self.assertNotEqual(one["skill_id"],two["skill_id"])
        self.assertEqual(len(self.skills.list_skills()),2)

    def test_missing_validation_marks_stale(self):
        skill=self.create_skill(last_validated_at=None,expires_at=None)
        self.assertEqual(skill["status"],"STALE")
        self.assertEqual(self.skills.list_skills(),[])

    def test_expired_skill_is_stale(self):
        skill=self.create_skill(expires_at=datetime.now(timezone.utc)-timedelta(seconds=1))
        self.assertEqual(skill["status"],"STALE")
        self.assertEqual(self.skills.list_skills(),[])

    def test_skill_validation_aged_30_days_becomes_stale(self):
        skill=self.create_skill(last_validated_at=datetime.now(timezone.utc)-timedelta(days=31),
            expires_at=None)
        self.assertEqual(skill["status"],"STALE")

    def test_invalid_version_or_non_https_source_rejected(self):
        with self.assertRaisesRegex(ValueError,"skill_version_semver_required"):
            self.create_skill(version="latest")
        with self.assertRaisesRegex(ValueError,"skill_source_must_be_https"):
            self.create_skill(source_urls=["http://unsafe.example"])

    def test_outcomes_record_and_summary(self):
        skill=self.create_skill()
        self.skills.record_outcome(skill_id=skill["skill_id"],task_id="t1",result="SUCCESS",note="verified")
        self.skills.record_outcome(skill_id=skill["skill_id"],task_id="t2",result="FAILURE")
        self.skills.record_outcome(skill_id=skill["skill_id"],task_id="t3",result="PARTIAL")
        summary=self.skills.summarize_outcomes(skill["skill_id"])
        self.assertEqual(summary["total"],3)
        self.assertEqual(summary["success_rate"],1/3)

    def test_tag_filter_and_include_stale(self):
        active=self.create_skill()
        stale=self.create_skill(name="other-skill",last_validated_at=None,expires_at=None,tags=["ops"])
        self.assertEqual(len(self.skills.list_skills(tag="research")),1)
        self.assertEqual(self.skills.list_skills(tag="ops"), [])
        self.assertEqual(len(self.skills.list_skills(tag="ops", include_stale=True)), 1)
        self.assertEqual(len(self.skills.list_skills(include_stale=True)),2)

    def test_runtime_api_persists_skill_and_outcome_across_reopen(self):
        import tempfile
        from pathlib import Path
        from autonomous_bounty_hunter.objective_runtime import ObjectiveRuntimeStore
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"abh.sqlite"
            runtime=ObjectiveRuntimeStore(path)
            skill=runtime.save_reusable_skill(name="persisted-skill",version="1.0.0",
                description="persisted",steps=["read public docs"],tags=["browser"],
                source_urls=["https://docs.example"],last_validated_at=datetime.now(timezone.utc),
                expires_at=datetime.now(timezone.utc)+timedelta(days=7))
            runtime.record_skill_outcome(skill_id=skill["skill_id"],task_id="task-1",result="SUCCESS")
            runtime.close()
            runtime=ObjectiveRuntimeStore(path)
            found=runtime.list_reusable_skills(tag="browser")
            self.assertEqual(found[0]["skill_id"],skill["skill_id"])
            self.assertEqual(runtime.summarize_skill_outcomes(skill["skill_id"])["success"],1)
            runtime.close()

    def test_sensitive_skill_content_rejected(self):
        with self.assertRaisesRegex(ValueError,"secret_like_content"):
            self.create_skill(description="API_KEY=bad")
        with self.assertRaisesRegex(ValueError,"secret_like_content"):
            self.create_skill(steps=["password: stored"])

if __name__=="__main__":
    unittest.main()
