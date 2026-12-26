import fcntl
import json
import logging
import os
import secrets
import ssl
import string
import subprocess
import sys
import threading
import time
import unittest
import tempfile
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from zoneinfo import ZoneInfo

import httpx
from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import DatabaseError, IntegrityError, connection, transaction
from django.test import Client, TestCase, TransactionTestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from findings.models import Finding
from projects.models import Project, Target

from .daily import due_targets
from .models import ModuleRun, Scan
from .modules import MODULES_BY_KEY
from .modules.base import Cancelled, FindingData, ModuleResult, ScanError, ScanModule, never_cancelled
from .modules.dependencies import DependenciesModule, trivy_lock
from .modules.headers import HeadersModule, page_location
from .modules.secrets import SecretsModule
from . import tasks, verdicts
from .tasks import run_scan


def make_target(project, name='로컬', kind='repo', path='/repo'):
    config = {'path': path} if kind == 'repo' else {'base_url': 'http://localhost:8081', 'token_location': 'header'}
    return Target.objects.create(project=project, name=name, kind=kind, environment='local', config=config)


def finding_data(fingerprint, location='settings.py:1'):
    return FindingData(
        fingerprint=fingerprint, rule_id='generic-api-key', title='Generic API Key', severity='critical',
        location=location, evidence='api_key = REDACTED', extra={'commit': 'abc123'},
    )


class ScanApiTestCase(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user('tester', password='correct-horse-battery')
        self.client.force_login(self.user)
        self.project = Project.objects.create(name='karaoke')
        self.repo = make_target(self.project, '로컬', 'repo')
        self.api = make_target(self.project, '관리자', 'api')
        # 테스트에서는 Redis에 실제로 보내지 않는다. 보내려고 했는지만 확인한다.
        patcher = patch('scans.tasks.run_scan')
        self.run_scan = patcher.start()
        self.addCleanup(patcher.stop)

    def start(self, project=None, client=None, data=None):
        url = reverse('api_scan_list', args=[(project or self.project).pk])
        return (client or self.client).post(url, data, content_type='application/json')


class ScanCreateApiTests(ScanApiTestCase):
    def test_전체_점검을_시작하면_201이고_해당하는_칸만_만든다(self):
        response = self.start()

        self.assertEqual(response.status_code, 201)
        scan = Scan.objects.get()
        self.assertEqual(scan.status, Scan.Status.QUEUED)
        # 저장소 대상 × (시크릿, 의존성) 두 칸만 생긴다. 보안 헤더는 로컬 API 대상에 해당하지 않는다.
        self.assertEqual(
            list(scan.runs.values_list('target', 'module')),
            [(self.repo.pk, 'secrets'), (self.repo.pk, 'dependencies')],
        )
        data = response.json()
        self.assertEqual(data['id'], scan.pk)
        self.assertEqual(data['status_label'], '대기')
        self.assertIsNone(data['source_scan'])
        self.assertEqual(
            data['modules'],
            [
                {'key': 'secrets', 'label': '시크릿 유출'},
                {'key': 'dependencies', 'label': '의존성 취약점'},
                {'key': 'headers', 'label': '보안 헤더'},
            ],
        )

    def test_만든_점검을_worker에_보낸다(self):
        self.start()

        self.run_scan.delay.assert_called_once_with(Scan.objects.get().pk)

    def test_화면에서_시작한_점검은_직접_실행이다(self):
        self.start()

        self.assertEqual(Scan.objects.get().trigger, Scan.Trigger.MANUAL)

    def test_실행_중인_점검이_있으면_409이고_새로_만들지_않는다(self):
        for active in Scan.ACTIVE:
            with self.subTest(status=active):
                Scan.objects.all().delete()
                Scan.objects.create(project=self.project, status=active)

                response = self.start()

                self.assertEqual(response.status_code, 409)
                self.assertEqual(Scan.objects.count(), 1)
                self.run_scan.delay.assert_not_called()

    def test_끝난_점검만_있으면_새로_시작할_수_있다(self):
        Scan.objects.create(project=self.project, status=Scan.Status.DONE)

        self.assertEqual(self.start().status_code, 201)

    def test_다른_프로젝트의_점검은_상관없다(self):
        other = Project.objects.create(name='investfeed')
        Scan.objects.create(project=other, status=Scan.Status.RUNNING)

        self.assertEqual(self.start().status_code, 201)

    def test_점검할_수_있는_대상이_없으면_400이다(self):
        project = Project.objects.create(name='API만 있음')
        make_target(project, '관리자', 'api')

        response = self.start(project)

        self.assertEqual(response.status_code, 400)
        self.assertIn('detail', response.json())
        self.assertFalse(Scan.objects.filter(project=project).exists())

    def test_worker에_보내지_못하면_503이고_점검을_남기지_않는다(self):
        self.run_scan.delay.side_effect = OSError('redis 연결 실패')

        with self.assertLogs('scans.tasks', 'ERROR'):
            response = self.start()

        self.assertEqual(response.status_code, 503)
        self.assertFalse(Scan.objects.exists())
        self.assertFalse(ModuleRun.objects.exists())

    def test_DB도_끝나지_않은_점검을_프로젝트마다_하나만_허용한다(self):
        Scan.objects.create(project=self.project, status=Scan.Status.RUNNING)

        with self.assertRaises(IntegrityError):
            Scan.objects.create(project=self.project)

    def test_없는_프로젝트는_404이다(self):
        response = self.client.post(reverse('api_scan_list', args=[9999]))

        self.assertEqual(response.status_code, 404)

    def test_로그인하지_않으면_403이다(self):
        response = self.start(client=Client())

        self.assertEqual(response.status_code, 403)
        self.assertFalse(Scan.objects.exists())

    def test_CSRF_토큰_없이는_시작할_수_없다(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.user)

        response = self.start(client=client)

        self.assertEqual(response.status_code, 403)
        self.assertFalse(Scan.objects.exists())


class ScanRescanApiTests(ScanApiTestCase):
    def setUp(self):
        super().setUp()
        # 끝난 지난 점검. 저장소 대상의 시크릿 칸은 발견, 의존성 칸은 실패였다.
        self.source = Scan.objects.create(project=self.project, status=Scan.Status.DONE)
        self.secrets_run = ModuleRun.objects.create(
            scan=self.source, target=self.repo, module='secrets', status=ModuleRun.Status.FOUND, finding_count=2,
        )
        self.deps_run = ModuleRun.objects.create(
            scan=self.source, target=self.repo, module='dependencies', status=ModuleRun.Status.FAILED,
        )

    def rescan(self, run_ids, source=None):
        return self.start(data={'source_scan': (source or self.source).pk, 'run_ids': run_ids})

    def test_고른_칸만_새_점검으로_다시_돌린다(self):
        response = self.rescan([self.deps_run.pk])

        self.assertEqual(response.status_code, 201)
        scan = Scan.objects.get(pk=response.json()['id'])
        self.assertEqual(scan.source_scan, self.source)
        self.assertEqual(response.json()['source_scan'], self.source.pk)
        self.assertEqual(list(scan.runs.values_list('target', 'module', 'status')), [(self.repo.pk, 'dependencies', 'queued')])
        self.run_scan.delay.assert_called_once_with(scan.pk)

    def test_지난_점검의_칸은_그대로_둔다(self):
        self.rescan([self.secrets_run.pk, self.deps_run.pk])

        self.secrets_run.refresh_from_db()
        self.assertEqual((self.secrets_run.scan, self.secrets_run.status), (self.source, ModuleRun.Status.FOUND))
        self.assertEqual(self.source.runs.count(), 2)

    def test_같은_칸을_여러_번_보내도_한_번만_돌린다(self):
        response = self.rescan([self.deps_run.pk, self.deps_run.pk])

        self.assertEqual(response.status_code, 201)
        self.assertEqual(Scan.objects.get(pk=response.json()['id']).runs.count(), 1)

    def test_재점검을_다시_점검할_수_있다(self):
        first = Scan.objects.get(pk=self.rescan([self.deps_run.pk]).json()['id'])
        first.status = Scan.Status.DONE
        first.save()

        response = self.rescan([first.runs.get().pk], source=first)

        self.assertEqual(response.status_code, 201)
        self.assertEqual(Scan.objects.get(pk=response.json()['id']).source_scan, first)

    def assert_rejected(self, response, field):
        self.assertEqual(response.status_code, 400)
        self.assertIn(field, response.json())
        # 지난 점검 하나만 남아 있어야 한다.
        self.assertEqual(Scan.objects.count(), 1)
        self.run_scan.delay.assert_not_called()

    def test_칸을_하나도_고르지_않으면_400이다(self):
        self.assert_rejected(self.rescan([]), 'run_ids')

    def test_다른_점검의_칸이_섞이면_400이다(self):
        other = Scan.objects.create(project=self.project, status=Scan.Status.DONE)
        other_run = ModuleRun.objects.create(scan=other, target=self.repo, module='secrets')

        response = self.rescan([self.deps_run.pk, other_run.pk])

        self.assertEqual(response.status_code, 400)
        self.assertIn('run_ids', response.json())
        self.assertEqual(Scan.objects.count(), 2)

    def test_다른_프로젝트의_점검은_400이다(self):
        other_project = Project.objects.create(name='investfeed')
        other = Scan.objects.create(project=other_project, status=Scan.Status.DONE)

        self.assertEqual(self.rescan([self.deps_run.pk], source=other).status_code, 400)
        self.assertFalse(Scan.objects.filter(source_scan__isnull=False).exists())

    def test_없는_점검은_400이다(self):
        self.assert_rejected(self.start(data={'source_scan': 9999, 'run_ids': [self.deps_run.pk]}), 'source_scan')

    def test_지금은_없는_모듈의_칸은_400이다(self):
        removed = ModuleRun.objects.create(scan=self.source, target=self.repo, module='removed')

        self.assert_rejected(self.rescan([removed.pk]), 'run_ids')

    def test_대상_종류가_바뀌어_해당하지_않는_칸은_400이다(self):
        self.repo.kind = Target.Kind.API
        self.repo.save()

        self.assert_rejected(self.rescan([self.deps_run.pk]), 'run_ids')

    def test_대상_환경이_바뀌어_해당하지_않는_칸은_400이다(self):
        # 운영일 때 보안 헤더를 점검한 뒤 로컬로 바꾼 대상. make_target은 로컬로 만든다.
        api = make_target(self.project, 'API', 'api')
        headers_run = ModuleRun.objects.create(scan=self.source, target=api, module='headers')

        self.assert_rejected(self.rescan([headers_run.pk]), 'run_ids')

    def test_실행_중인_점검이_있으면_409이다(self):
        Scan.objects.create(project=self.project, status=Scan.Status.RUNNING)

        self.assertEqual(self.rescan([self.deps_run.pk]).status_code, 409)
        self.assertFalse(Scan.objects.filter(source_scan__isnull=False).exists())

    def test_지난_점검을_지우면_재점검도_함께_지운다(self):
        scan_id = self.rescan([self.deps_run.pk]).json()['id']

        self.source.delete()

        self.assertFalse(Scan.objects.filter(pk=scan_id).exists())
        self.assertFalse(ModuleRun.objects.filter(scan_id=scan_id).exists())


class ScanCancelApiTests(ScanApiTestCase):
    def cancel(self, scan, client=None):
        return (client or self.client).post(reverse('api_scan_cancel', args=[scan.pk]), content_type='application/json')

    def make_scan(self, status=Scan.Status.RUNNING):
        scan = Scan.objects.create(project=self.project, status=status)
        self.done_run = ModuleRun.objects.create(
            scan=scan, target=self.repo, module='secrets', status=ModuleRun.Status.FOUND, finding_count=2,
        )
        self.running_run = ModuleRun.objects.create(
            scan=scan, target=self.repo, module='dependencies', status=ModuleRun.Status.RUNNING,
        )
        self.queued_run = ModuleRun.objects.create(scan=scan, target=self.api, module='other')
        return scan

    def test_실행_중인_점검을_취소하면_끝나지_않은_칸만_취소로_바꾼다(self):
        scan = self.make_scan()

        response = self.cancel(scan)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['status_label'], '취소')
        scan.refresh_from_db()
        self.assertEqual(scan.status, Scan.Status.CANCELLED)
        self.assertIsNotNone(scan.finished_at)
        statuses = dict(scan.runs.values_list('pk', 'status'))
        self.assertEqual(statuses, {
            self.done_run.pk: ModuleRun.Status.FOUND,
            self.running_run.pk: ModuleRun.Status.CANCELLED,
            self.queued_run.pk: ModuleRun.Status.CANCELLED,
        })

    def test_취소한_점검의_칸은_모두_다시_해_볼_칸이_아니다(self):
        # 취소하기 전에 일시적 실패로 끝난 칸도 마찬가지다. 사용자가 점검 전체를 그만두라고 했기 때문이다.
        scan = self.make_scan()
        ModuleRun.objects.filter(pk=self.done_run.pk).update(status=ModuleRun.Status.FAILED, retryable=True)

        self.cancel(scan)

        self.assertEqual(set(scan.runs.values_list('retryable', flat=True)), {False})

    def test_대기_중인_점검도_취소할_수_있다(self):
        self.assertEqual(self.cancel(self.make_scan(Scan.Status.QUEUED)).status_code, 200)

    def test_취소하면_바로_새_점검을_시작할_수_있다(self):
        self.cancel(self.make_scan())

        self.assertEqual(self.start().status_code, 201)

    def test_끝난_점검은_409이고_그대로_둔다(self):
        for finished in [Scan.Status.DONE, Scan.Status.CANCELLED]:
            with self.subTest(status=finished):
                scan = Scan.objects.create(project=self.project, status=finished)
                run = ModuleRun.objects.create(scan=scan, target=self.repo, module='secrets', status=ModuleRun.Status.FAILED)

                response = self.cancel(scan)

                self.assertEqual(response.status_code, 409)
                scan.refresh_from_db()
                run.refresh_from_db()
                self.assertEqual((scan.status, run.status), (finished, ModuleRun.Status.FAILED))

    def test_없는_점검은_404이다(self):
        response = self.client.post(reverse('api_scan_cancel', args=[9999]))

        self.assertEqual(response.status_code, 404)

    def test_로그인하지_않으면_403이다(self):
        scan = self.make_scan()

        self.assertEqual(self.cancel(scan, client=Client()).status_code, 403)
        scan.refresh_from_db()
        self.assertEqual(scan.status, Scan.Status.RUNNING)

    def test_CSRF_토큰_없이는_취소할_수_없다(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.user)
        scan = self.make_scan()

        self.assertEqual(self.cancel(scan, client=client).status_code, 403)


class ScanListApiTests(ScanApiTestCase):
    def test_최근_점검부터_칸_상태별_개수와_발견_건수를_함께_돌려준다(self):
        old = Scan.objects.create(project=self.project, status=Scan.Status.DONE)
        ModuleRun.objects.create(
            scan=old, target=self.repo, module='secrets', status=ModuleRun.Status.FOUND, finding_count=2,
        )
        ModuleRun.objects.create(scan=old, target=self.api, module='other', status=ModuleRun.Status.FAILED)
        new = Scan.objects.create(project=self.project)
        ModuleRun.objects.create(scan=new, target=self.repo, module='secrets', status=ModuleRun.Status.PASSED)
        ModuleRun.objects.create(scan=new, target=self.api, module='other', status=ModuleRun.Status.RUNNING)

        response = self.client.get(reverse('api_scan_list', args=[self.project.pk]))

        self.assertEqual(response.status_code, 200)
        first, second = response.json()
        self.assertEqual(first['id'], new.pk)
        self.assertEqual(
            (first['run_count'], first['finished_run_count'], first['finding_count'], first['failed_count']),
            (2, 1, 0, 0),
        )
        self.assertEqual(second['id'], old.pk)
        # 발견은 칸 수(1)가 아니라 건수(2)를 센다.
        self.assertEqual(
            (second['run_count'], second['finished_run_count'], second['finding_count'], second['failed_count']),
            (2, 2, 2, 1),
        )

    def test_칸이_없는_점검의_발견_건수는_0이다(self):
        Scan.objects.create(project=self.project)

        response = self.client.get(reverse('api_scan_list', args=[self.project.pk]))

        self.assertEqual(response.json()[0]['finding_count'], 0)

    def test_다른_프로젝트의_점검은_보이지_않는다(self):
        other = Project.objects.create(name='investfeed')
        Scan.objects.create(project=other)

        response = self.client.get(reverse('api_scan_list', args=[self.project.pk]))

        self.assertEqual(response.json(), [])


class ScanDetailApiTests(ScanApiTestCase):
    def test_격자에_필요한_모듈_대상_칸을_돌려준다(self):
        scan = Scan.objects.create(project=self.project)
        ModuleRun.objects.create(
            scan=scan, target=self.repo, module='secrets', status=ModuleRun.Status.FOUND,
            finding_count=2, tool_version='8.30.1', raw_output_path='scan-1/run-1-secrets.json',
        )

        response = self.client.get(reverse('api_scan_detail', args=[scan.pk]))

        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data['project'], {'id': self.project.pk, 'name': 'karaoke'})
        self.assertEqual([target['name'] for target in data['targets']], ['로컬', '관리자'])
        self.assertEqual(data['targets'][0]['kind_label'], '저장소')
        run = data['runs'][0]
        self.assertEqual(run['target'], self.repo.pk)
        self.assertEqual(run['status_label'], '발견')
        self.assertEqual(run['finding_count'], 2)
        self.assertEqual(run['unchecked'], [])
        # 서버 안의 파일 경로는 화면에 보낼 필요가 없다.
        self.assertNotIn('raw_output_path', run)

    def test_대상마다_해당하는_모듈을_환경까지_따져서_보낸다(self):
        prod_api = make_target(self.project, '운영 API', 'api')
        Target.objects.filter(pk=prod_api.pk).update(environment=Target.Environment.PROD)
        scan = Scan.objects.create(project=self.project)

        response = self.client.get(reverse('api_scan_detail', args=[scan.pk]))

        modules = {target['name']: target['modules'] for target in response.json()['targets']}
        # 보안 헤더는 같은 API 대상이라도 로컬에는 해당하지 않는다.
        self.assertEqual(modules, {'로컬': ['secrets', 'dependencies'], '관리자': [], '운영 API': ['headers']})

    def test_점검을_시작한_뒤에_등록한_대상은_빼고_보낸다(self):
        scan = Scan.objects.create(project=self.project)
        make_target(self.project, '나중에 등록', 'repo')

        response = self.client.get(reverse('api_scan_detail', args=[scan.pk]))

        self.assertEqual([target['name'] for target in response.json()['targets']], ['로컬', '관리자'])

    def test_없는_점검은_404이다(self):
        self.assertEqual(self.client.get(reverse('api_scan_detail', args=[9999])).status_code, 404)

    def test_로그인하지_않으면_403이다(self):
        scan = Scan.objects.create(project=self.project)

        self.assertEqual(Client().get(reverse('api_scan_detail', args=[scan.pk])).status_code, 403)


class FakeModule(ScanModule):
    """정해 둔 결과를 돌려주거나 정해 둔 오류를 일으키는 가짜 모듈"""

    kinds = (Target.Kind.REPO,)

    def __init__(self, key, result=None, error=None, during_run=None):
        self.key = key
        self.result = result
        self.error = error
        # 도구가 도는 도중에 일어나는 일(예: 점검 취소)을 흉내 낸다.
        self.during_run = during_run

    def run(self, target, cancelled):
        if self.during_run:
            self.during_run()
        if self.error:
            raise self.error
        return self.result


class CheckingModule(ScanModule):
    """도는 도중에 취소 확인 함수를 불러 보고, 돌려받은 답을 남기는 가짜 모듈"""

    key = 'checking'
    kinds = (Target.Kind.REPO,)

    def __init__(self, before_check):
        self.before_check = before_check
        self.answers = []

    def run(self, target, cancelled):
        self.before_check()
        self.answers.append(cancelled())
        return ModuleResult('1.0.0', b'[]')


class RunScanTests(TestCase):
    def setUp(self):
        self.results_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.results_dir.cleanup)
        settings_patch = override_settings(SELFSPAR_SCAN_RESULTS_DIR=Path(self.results_dir.name))
        settings_patch.enable()
        self.addCleanup(settings_patch.disable)

        fakes = {
            'found': FakeModule('found', ModuleResult('1.0.0', b'[1, 2, 3]', [finding_data(f'fp-{n}') for n in range(3)])),
            'passed': FakeModule('passed', ModuleResult('1.0.0', b'[]')),
            'scan_error': FakeModule('scan_error', error=ScanError('저장소 폴더를 찾을 수 없습니다')),
            'crash': FakeModule('crash', error=KeyError('path')),
        }
        modules_patch = patch.dict(MODULES_BY_KEY, fakes)
        modules_patch.start()
        self.addCleanup(modules_patch.stop)

        project = Project.objects.create(name='karaoke')
        self.target = make_target(project)
        self.scan = Scan.objects.create(project=project)

    def make_run(self, module):
        return ModuleRun.objects.create(scan=self.scan, target=self.target, module=module)

    def test_찾으면_발견이고_원본_결과를_파일로_보관한다(self):
        run = self.make_run('found')

        run_scan(self.scan.pk)

        run.refresh_from_db()
        self.assertEqual(run.status, ModuleRun.Status.FOUND)
        self.assertEqual(run.finding_count, 3)
        self.assertEqual(run.tool_version, '1.0.0')
        self.assertIsNotNone(run.started_at)
        self.assertIsNotNone(run.finished_at)
        self.assertEqual(run.raw_output_path, f'scan-{self.scan.pk}/run-{run.pk}-found.json')
        saved = Path(self.results_dir.name) / run.raw_output_path
        self.assertEqual(saved.read_bytes(), b'[1, 2, 3]')

    def test_못_찾으면_이상_없음이다(self):
        run = self.make_run('passed')

        run_scan(self.scan.pk)

        run.refresh_from_db()
        self.assertEqual(run.status, ModuleRun.Status.PASSED)
        self.assertEqual(run.finding_count, 0)
        self.assertEqual(run.unchecked, [])

    def test_확인하지_못한_규칙_묶음을_칸에_저장한다(self):
        group = {'reason': 'redirect', 'message': 'm', 'hint': 'h', 'rules': [{'id': 'csp-missing', 'severity': 'medium'}]}
        MODULES_BY_KEY['passed'].result = ModuleResult('1.0.0', b'[]', unchecked=[group])
        run = self.make_run('passed')

        run_scan(self.scan.pk)

        run.refresh_from_db()
        self.assertEqual((run.status, run.unchecked), (ModuleRun.Status.PASSED, [group]))

    def test_도구가_실패하면_실패이고_오류_내용을_남긴다(self):
        run = self.make_run('scan_error')

        run_scan(self.scan.pk)

        run.refresh_from_db()
        self.assertEqual(run.status, ModuleRun.Status.FAILED)
        self.assertEqual(run.error_message, '저장소 폴더를 찾을 수 없습니다')
        self.assertEqual(run.raw_output_path, '')
        self.assertFalse(run.retryable)

    def test_일시적_실패면_다시_해_볼_만하다고_남긴다(self):
        MODULES_BY_KEY['scan_error'].error = ScanError('제한 시간을 넘겨 중단했습니다.', retryable=True)
        run = self.make_run('scan_error')

        run_scan(self.scan.pk)

        run.refresh_from_db()
        self.assertEqual((run.status, run.retryable), (ModuleRun.Status.FAILED, True))

    def test_예상하지_못한_오류도_실패로_남기고_자세한_내용은_로그에_쓴다(self):
        run = self.make_run('crash')

        with self.assertLogs('scans.tasks', 'ERROR'):
            run_scan(self.scan.pk)

        run.refresh_from_db()
        self.assertEqual(run.status, ModuleRun.Status.FAILED)
        self.assertIn('worker 로그', run.error_message)

    def test_한_칸이_실패해도_나머지_칸을_실행하고_점검을_끝낸다(self):
        failed = self.make_run('scan_error')
        found = self.make_run('found')

        run_scan(self.scan.pk)

        failed.refresh_from_db()
        found.refresh_from_db()
        self.scan.refresh_from_db()
        self.assertEqual(failed.status, ModuleRun.Status.FAILED)
        self.assertEqual(found.status, ModuleRun.Status.FOUND)
        self.assertEqual(self.scan.status, Scan.Status.DONE)
        self.assertIsNotNone(self.scan.finished_at)

    def test_칸을_끝내다_오류가_나도_그_칸만_실패로_두고_다음_칸으로_넘어간다(self):
        broken = self.make_run('found')
        later = self.make_run('passed')
        real_run_module = tasks.run_module

        def first_breaks(run):
            if run.pk == broken.pk:
                raise RuntimeError('실패 기록 중 DB 오류')
            return real_run_module(run)

        with patch('scans.tasks.run_module', side_effect=first_breaks):
            with self.assertLogs('scans.tasks', 'ERROR'):
                run_scan(self.scan.pk)

        broken.refresh_from_db()
        later.refresh_from_db()
        self.scan.refresh_from_db()
        self.assertEqual((broken.status, broken.error_message), (ModuleRun.Status.FAILED, tasks.RUNNER_ERROR))
        self.assertEqual(later.status, ModuleRun.Status.PASSED)
        self.assertEqual(self.scan.status, Scan.Status.DONE)

    def test_실행기_자체가_멈춰도_점검은_완료로_끝나지_않은_칸은_실패로_바꾼다(self):
        first = self.make_run('found')
        second = self.make_run('passed')
        real_fail_unfinished = tasks.fail_unfinished
        calls = []

        def flaky(runs):
            # 칸 하나의 실패 기록까지 실패해서 반복 전체가 멈추는 경우를 만든다. 마지막 정리는 정상으로 돈다.
            calls.append(runs)
            if len(calls) == 1:
                raise DatabaseError('DB 연결 끊김')
            return real_fail_unfinished(runs)

        with patch('scans.tasks.run_module', side_effect=RuntimeError('버그')), \
                patch('scans.tasks.fail_unfinished', side_effect=flaky):
            with self.assertLogs('scans.tasks', 'ERROR'), self.assertRaises(DatabaseError):
                run_scan(self.scan.pk)

        self.scan.refresh_from_db()
        self.assertEqual(self.scan.status, Scan.Status.DONE)
        for run in (first, second):
            run.refresh_from_db()
            self.assertEqual((run.status, run.error_message), (ModuleRun.Status.FAILED, tasks.RUNNER_ERROR))

    def test_실행기가_멈춰도_이미_끝난_칸의_결과는_그대로_둔다(self):
        done = self.make_run('found')
        broken = self.make_run('passed')
        real_run_module = tasks.run_module
        real_fail_unfinished = tasks.fail_unfinished

        def second_breaks(run):
            if run.pk == broken.pk:
                raise RuntimeError('버그')
            return real_run_module(run)

        calls = []

        def first_call_breaks(runs):
            calls.append(runs)
            if len(calls) == 1:
                raise DatabaseError('DB 연결 끊김')
            return real_fail_unfinished(runs)

        with patch('scans.tasks.run_module', side_effect=second_breaks), \
                patch('scans.tasks.fail_unfinished', side_effect=first_call_breaks):
            with self.assertLogs('scans.tasks', 'ERROR'), self.assertRaises(DatabaseError):
                run_scan(self.scan.pk)

        done.refresh_from_db()
        broken.refresh_from_db()
        self.assertEqual((done.status, done.finding_count), (ModuleRun.Status.FOUND, 3))
        self.assertEqual(broken.status, ModuleRun.Status.FAILED)

    def cancel_scan(self):
        """web에서 취소 요청이 들어온 것처럼 점검을 취소한다."""
        scan = Scan.objects.get(pk=self.scan.pk)
        scan.cancel()

    def assert_cancelled(self, *runs):
        self.scan.refresh_from_db()
        self.assertEqual(self.scan.status, Scan.Status.CANCELLED)
        for run in runs:
            run.refresh_from_db()
            self.assertEqual(run.status, ModuleRun.Status.CANCELLED)

    def test_시작하기_전에_취소된_점검은_실행하지_않는다(self):
        run = self.make_run('found')
        self.cancel_scan()

        run_scan(self.scan.pk)

        self.assert_cancelled(run)
        self.assertIsNone(run.started_at)
        self.assertFalse(run.findings.exists())

    def test_도구가_도는_중에_취소되면_결과를_저장하지_않고_남은_칸도_실행하지_않는다(self):
        MODULES_BY_KEY['cancel_while_running'] = FakeModule(
            'cancel_while_running', ModuleResult('1.0.0', b'[1]', [finding_data('fp-1')]), during_run=self.cancel_scan,
        )
        running = self.make_run('cancel_while_running')
        later = self.make_run('found')

        run_scan(self.scan.pk)

        self.assert_cancelled(running, later)
        # 취소 뒤에 도구가 결과를 내도 저장하지 않는다.
        self.assertEqual((running.finding_count, running.raw_output_path), (0, ''))
        self.assertFalse(running.findings.exists())
        self.assertIsNone(later.started_at)

    def test_도구를_멈춰서_끝나면_칸은_취소로_남는다(self):
        MODULES_BY_KEY['stopped'] = FakeModule('stopped', error=Cancelled(), during_run=self.cancel_scan)
        run = self.make_run('stopped')

        run_scan(self.scan.pk)

        self.assert_cancelled(run)
        self.assertEqual(run.error_message, '')

    def test_취소한_뒤에_도구가_실패해도_취소를_덮어쓰지_않는다(self):
        MODULES_BY_KEY['fail_after_cancel'] = FakeModule(
            'fail_after_cancel', error=ScanError('trivy 실행에 실패했습니다'), during_run=self.cancel_scan,
        )
        run = self.make_run('fail_after_cancel')

        run_scan(self.scan.pk)

        self.assert_cancelled(run)

    def test_끝난_칸은_취소해도_결과가_남는다(self):
        done = self.make_run('found')
        MODULES_BY_KEY['cancel_while_running'] = FakeModule(
            'cancel_while_running', ModuleResult('1.0.0', b'[]'), during_run=self.cancel_scan,
        )
        self.make_run('cancel_while_running')

        run_scan(self.scan.pk)

        done.refresh_from_db()
        self.assertEqual((done.status, done.finding_count), (ModuleRun.Status.FOUND, 3))

    def test_점검을_시작할_때_신호를_남긴다(self):
        # 칸이 없어서 칸 시작 신호는 없고, 점검 시작 신호만 남는다.
        run_scan(self.scan.pk)

        self.scan.refresh_from_db()
        self.assertIsNotNone(self.scan.heartbeat_at)

    def test_칸을_시작할_때마다_신호를_남긴다(self):
        seen = []

        def record_heartbeat():
            seen.append(Scan.objects.get(pk=self.scan.pk).heartbeat_at)

        MODULES_BY_KEY['first'] = FakeModule('first', ModuleResult('1.0.0', b'[]'), during_run=record_heartbeat)
        MODULES_BY_KEY['second'] = FakeModule('second', ModuleResult('1.0.0', b'[]'), during_run=record_heartbeat)
        first = self.make_run('first')
        second = self.make_run('second')

        run_scan(self.scan.pk)

        first.refresh_from_db()
        second.refresh_from_db()
        self.assertEqual(seen, [first.started_at, second.started_at])

    def test_도구가_도는_동안_취소를_확인하면서_살아_있다는_신호를_남긴다(self):
        long_ago = timezone.now() - timedelta(minutes=10)

        def make_heartbeat_old():
            Scan.objects.filter(pk=self.scan.pk).update(heartbeat_at=long_ago)

        module = MODULES_BY_KEY['checking'] = CheckingModule(before_check=make_heartbeat_old)
        run = self.make_run('checking')

        run_scan(self.scan.pk)

        self.scan.refresh_from_db()
        run.refresh_from_db()
        self.assertEqual(module.answers, [False])
        self.assertGreater(self.scan.heartbeat_at, long_ago)
        self.assertEqual(run.status, ModuleRun.Status.PASSED)

    def test_취소된_칸은_취소를_확인하면_취소됐다고_답한다(self):
        module = MODULES_BY_KEY['checking'] = CheckingModule(before_check=self.cancel_scan)
        run = self.make_run('checking')

        run_scan(self.scan.pk)

        self.assertEqual(module.answers, [True])
        self.assert_cancelled(run)

    def test_worker가_멈춘_것으로_정리된_뒤에는_결과를_저장하지_않고_남은_칸도_실행하지_않는다(self):
        def looks_stopped():
            # 도구가 도는 도중에 신호가 5분 넘게 끊긴 것처럼 만들고 정리 작업을 돌린다(worker가 아주 느렸던 경우).
            Scan.objects.filter(pk=self.scan.pk).update(heartbeat_at=timezone.now() - timedelta(minutes=6))
            with self.assertLogs('scans.tasks', 'WARNING'):
                tasks.cleanup_stale_scans()

        MODULES_BY_KEY['slow'] = FakeModule(
            'slow', ModuleResult('1.0.0', b'[1]', [finding_data('fp-1')]), during_run=looks_stopped,
        )
        slow = self.make_run('slow')
        later = self.make_run('found')

        run_scan(self.scan.pk)

        self.scan.refresh_from_db()
        slow.refresh_from_db()
        later.refresh_from_db()
        self.assertEqual(self.scan.status, Scan.Status.DONE)
        self.assertEqual((slow.status, slow.error_message, slow.finding_count), (ModuleRun.Status.FAILED, tasks.WORKER_LOST, 0))
        self.assertFalse(slow.findings.exists())
        self.assertEqual((later.status, later.error_message), (ModuleRun.Status.FAILED, tasks.WORKER_LOST))
        self.assertIsNone(later.started_at)


class CleanupStaleScansTests(TestCase):
    """worker가 멈춰 끝나지 않은 점검 정리(cleanup_stale_scans)"""

    def setUp(self):
        self.project = Project.objects.create(name='karaoke')
        self.target = make_target(self.project)
        now = timezone.now()
        self.long_ago = now - timedelta(minutes=6)
        self.recently = now - timedelta(minutes=1)

    def make_scan(self, status=Scan.Status.RUNNING, created_at=None, heartbeat_at=None):
        scan = Scan.objects.create(project=self.project)
        # created_at은 만들 때 자동으로 지금이 들어가서, 지난 시각은 만든 뒤에 바꾼다.
        Scan.objects.filter(pk=scan.pk).update(
            status=status, created_at=created_at or self.long_ago, heartbeat_at=heartbeat_at,
        )
        scan.refresh_from_db()
        return scan

    def make_run(self, scan, module, **fields):
        return ModuleRun.objects.create(scan=scan, target=self.target, module=module, **fields)

    def assert_status(self, obj, status, error_message=None):
        obj.refresh_from_db()
        self.assertEqual(obj.status, status)
        if error_message is not None:
            self.assertEqual(obj.error_message, error_message)

    def test_신호가_5분_넘게_끊긴_점검은_완료로_끝나지_않은_칸은_실패로_바꾼다(self):
        scan = self.make_scan(heartbeat_at=self.long_ago)
        done = self.make_run(scan, 'a', status=ModuleRun.Status.PASSED, started_at=self.long_ago, finished_at=self.long_ago)
        running = self.make_run(scan, 'b', status=ModuleRun.Status.RUNNING, started_at=self.long_ago)
        queued = self.make_run(scan, 'c')

        with self.assertLogs('scans.tasks', 'WARNING'):
            tasks.cleanup_stale_scans()

        self.assert_status(scan, Scan.Status.DONE)
        self.assertIsNotNone(scan.finished_at)
        self.assert_status(done, ModuleRun.Status.PASSED, '')
        self.assert_status(running, ModuleRun.Status.FAILED, tasks.WORKER_LOST)
        self.assert_status(queued, ModuleRun.Status.FAILED, tasks.WORKER_LOST)
        # worker가 끊긴 것은 일시적 실패다. 이미 끝난 칸은 그대로 둔다.
        self.assertEqual((done.retryable, running.retryable, queued.retryable), (False, True, True))

    def test_신호가_최근에_있으면_그대로_둔다(self):
        scan = self.make_scan(heartbeat_at=self.recently)
        running = self.make_run(scan, 'a', status=ModuleRun.Status.RUNNING, started_at=self.long_ago)
        queued = self.make_run(scan, 'b')

        tasks.cleanup_stale_scans()

        self.assert_status(scan, Scan.Status.RUNNING)
        self.assert_status(running, ModuleRun.Status.RUNNING)
        self.assert_status(queued, ModuleRun.Status.QUEUED)

    def test_오래_대기했어도_방금_실행을_시작한_점검은_그대로_둔다(self):
        # worker가 꺼져 있는 동안 기다리다가 방금 시작한 경우. 시작할 때 신호를 남겨서 만든 시각과 상관없다.
        scan = self.make_scan(created_at=timezone.now() - timedelta(hours=3), heartbeat_at=self.recently)
        queued = self.make_run(scan, 'a')

        tasks.cleanup_stale_scans()

        self.assert_status(scan, Scan.Status.RUNNING)
        self.assert_status(queued, ModuleRun.Status.QUEUED)

    def test_찾은_뒤에_신호가_들어오면_정리하지_않는다(self):
        scan = self.make_scan(heartbeat_at=self.long_ago)
        running = self.make_run(scan, 'a', status=ModuleRun.Status.RUNNING, started_at=self.long_ago)
        calls = []

        @contextmanager
        def heartbeat_arrives(*args, **kwargs):
            # 멈춘 점검을 찾은 뒤, 바꾸기 직전에 worker가 신호를 남긴 경우를 만든다.
            calls.append(args)
            Scan.objects.filter(pk=scan.pk).update(heartbeat_at=timezone.now())
            with transaction.atomic(*args, **kwargs):
                yield

        # tasks.py가 쓰는 transaction 이름만 바꾼다. Django 전체의 transaction.atomic은 그대로 둔다.
        with patch('scans.tasks.transaction', SimpleNamespace(atomic=heartbeat_arrives)):
            tasks.cleanup_stale_scans()

        self.assertEqual(len(calls), 1)
        self.assert_status(scan, Scan.Status.RUNNING)
        self.assert_status(running, ModuleRun.Status.RUNNING)

    def test_신호가_없는_실행_중_점검은_건드리지_않는다(self):
        # 신호 기능을 넣기 전에 시작한 점검. 자동으로 정리하지 않고 화면에서 취소해 푼다.
        scan = self.make_scan(heartbeat_at=None)

        tasks.cleanup_stale_scans()

        self.assert_status(scan, Scan.Status.RUNNING)

    def test_끝났거나_취소된_점검은_건드리지_않는다(self):
        for status in (Scan.Status.DONE, Scan.Status.CANCELLED):
            with self.subTest(status=status):
                scan = self.make_scan(status=status, heartbeat_at=self.long_ago)
                run = self.make_run(scan, 'a', status=ModuleRun.Status.CANCELLED, started_at=self.long_ago)

                tasks.cleanup_stale_scans()

                self.assert_status(scan, status)
                self.assert_status(run, ModuleRun.Status.CANCELLED, '')

    def test_2시간_넘게_대기인_점검은_취소한다(self):
        scan = self.make_scan(status=Scan.Status.QUEUED, created_at=timezone.now() - timedelta(hours=2, minutes=1))
        queued = self.make_run(scan, 'a')

        with self.assertLogs('scans.tasks', 'WARNING'):
            tasks.cleanup_stale_scans()

        self.assert_status(scan, Scan.Status.CANCELLED)
        self.assertIsNotNone(scan.finished_at)
        self.assert_status(queued, ModuleRun.Status.CANCELLED)
        # 사용자가 취소한 것과 달리, 자동 점검이 다시 해 볼 수 있다.
        self.assertTrue(queued.retryable)

    def test_2시간이_안_된_대기_점검은_그대로_둔다(self):
        scan = self.make_scan(status=Scan.Status.QUEUED, created_at=timezone.now() - timedelta(hours=1, minutes=59))
        queued = self.make_run(scan, 'a')

        tasks.cleanup_stale_scans()

        self.assert_status(scan, Scan.Status.QUEUED)
        self.assert_status(queued, ModuleRun.Status.QUEUED)

    def test_정리한_점검의_프로젝트는_바로_새_점검을_시작할_수_있다(self):
        scan = self.make_scan(heartbeat_at=self.long_ago)
        self.make_run(scan, 'a', status=ModuleRun.Status.RUNNING, started_at=self.long_ago)

        with self.assertLogs('scans.tasks', 'WARNING'):
            tasks.cleanup_stale_scans()

        self.assertFalse(self.project.scans.filter(status__in=Scan.ACTIVE).exists())


class CleanupOrphansTests(TestCase):
    """지운 점검이 남긴 원본 결과 파일과 발견 정리(cleanup_orphans)"""

    def setUp(self):
        self.results_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.results_dir.cleanup)
        self.root = Path(self.results_dir.name)
        settings_patch = override_settings(SELFSPAR_SCAN_RESULTS_DIR=self.root)
        settings_patch.enable()
        self.addCleanup(settings_patch.disable)

        self.project = Project.objects.create(name='karaoke')
        self.target = make_target(self.project)
        self.scan = Scan.objects.create(project=self.project, status=Scan.Status.DONE)
        self.run = ModuleRun.objects.create(scan=self.scan, target=self.target, module='secrets', status=ModuleRun.Status.FOUND)
        self.two_days_ago = (timezone.now() - timedelta(days=2)).timestamp()

    def make_file(self, relative, old=True):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b'{}')
        if old:
            os.utime(path, (self.two_days_ago, self.two_days_ago))
        return path

    def make_old(self, path):
        os.utime(path, (self.two_days_ago, self.two_days_ago))

    def make_finding(self, fingerprint, runs=()):
        finding = Finding.objects.create(
            target=self.target, module='secrets', fingerprint=fingerprint, rule_id='r', title='t', severity='high', location='a:1',
        )
        finding.runs.add(*runs)
        return finding

    def test_어느_칸도_가리키지_않는_오래된_파일은_지운다(self):
        orphan = self.make_file('scan-99/run-1-secrets.json')

        tasks.cleanup_orphans()

        self.assertFalse(orphan.exists())

    def test_칸이_가리키는_파일은_오래되어도_남긴다(self):
        kept = self.make_file('scan-1/run-1-secrets.json')
        ModuleRun.objects.filter(pk=self.run.pk).update(raw_output_path='scan-1/run-1-secrets.json')

        tasks.cleanup_orphans()

        self.assertTrue(kept.exists())

    def test_방금_쓴_파일은_가리키는_칸이_없어도_남긴다(self):
        # 칸이 파일을 쓰고 아직 경로를 적기 전인 경우
        fresh = self.make_file('scan-1/run-2-secrets.json', old=False)

        tasks.cleanup_orphans()

        self.assertTrue(fresh.exists())

    def test_오래된_빈_폴더는_지우고_방금_만든_빈_폴더는_남긴다(self):
        old_folder = self.root / 'scan-98'
        old_folder.mkdir()
        self.make_old(old_folder)
        new_folder = self.root / 'scan-97'
        new_folder.mkdir()

        tasks.cleanup_orphans()

        self.assertFalse(old_folder.exists())
        self.assertTrue(new_folder.exists())

    def test_파일을_지워서_빈_폴더는_다음_정리_때_지운다(self):
        orphan = self.make_file('scan-99/run-1-secrets.json')
        self.make_old(orphan.parent)

        tasks.cleanup_orphans()
        self.assertFalse(orphan.exists())
        # 파일을 지우면서 폴더의 수정 시각이 지금으로 바뀌었다.
        self.assertTrue(orphan.parent.exists())

        self.make_old(orphan.parent)
        tasks.cleanup_orphans()
        self.assertFalse(orphan.parent.exists())

    def test_결과_폴더가_없으면_알리고_발견은_정리한다(self):
        self.results_dir.cleanup()
        orphan = self.make_finding('gone')

        with self.assertLogs('scans.tasks', 'WARNING'):
            tasks.cleanup_orphans()

        self.assertFalse(Finding.objects.filter(pk=orphan.pk).exists())

    def test_원본_결과_파일_모양이_아닌_것은_오래되어도_지우지_않는다(self):
        others = [self.make_file('notes.txt'), self.make_file('scan-1/memo.txt'), self.make_file('backup/run-1-secrets.json')]

        tasks.cleanup_orphans()

        for path in others:
            self.assertTrue(path.exists(), path)

    def test_예전_이름의_원본_결과_파일도_가리키는_칸이_없으면_지운다(self):
        orphan = self.make_file('scan-99/task-1-secrets.json')

        tasks.cleanup_orphans()

        self.assertFalse(orphan.exists())

    def test_심볼릭_링크는_따라가지_않는다(self):
        outside = tempfile.TemporaryDirectory()
        self.addCleanup(outside.cleanup)
        target_file = Path(outside.name) / 'run-1-secrets.json'
        target_file.write_bytes(b'{}')
        os.utime(target_file, (self.two_days_ago, self.two_days_ago))
        (self.root / 'scan-50').symlink_to(outside.name)
        self.make_file('scan-51/run-1-secrets.json').unlink()
        (self.root / 'scan-51' / 'run-2-secrets.json').symlink_to(target_file)

        tasks.cleanup_orphans()

        self.assertTrue(target_file.exists())
        self.assertTrue((self.root / 'scan-51' / 'run-2-secrets.json').is_symlink())

    def test_폴더_하나를_정리하지_못해도_다른_폴더는_정리한다(self):
        stuck = self.make_file('scan-1/run-1-secrets.json')
        orphan = self.make_file('scan-2/run-2-secrets.json')
        real_unlink = Path.unlink

        def fail_in_scan_1(path, *args, **kwargs):
            if path.parent.name == 'scan-1':
                raise PermissionError('막힘')
            return real_unlink(path, *args, **kwargs)

        with patch.object(Path, 'unlink', fail_in_scan_1), self.assertLogs('scans.tasks', 'ERROR'):
            tasks.cleanup_orphans()

        self.assertTrue(stuck.exists())
        self.assertFalse(orphan.exists())

    def test_이어진_칸이_없는_발견은_지우고_이어진_발견은_남긴다(self):
        orphan = self.make_finding('gone')
        linked = self.make_finding('seen', runs=[self.run])

        with self.assertLogs('scans.tasks', 'INFO'):
            tasks.cleanup_orphans()

        self.assertFalse(Finding.objects.filter(pk=orphan.pk).exists())
        self.assertTrue(Finding.objects.filter(pk=linked.pk).exists())

    def test_점검을_지우면_그_점검만_본_발견은_다음_정리_때_지운다(self):
        other_scan = Scan.objects.create(project=self.project, status=Scan.Status.DONE)
        other_run = ModuleRun.objects.create(scan=other_scan, target=self.target, module='secrets')
        only_here = self.make_finding('only', runs=[self.run])
        both = self.make_finding('both', runs=[self.run, other_run])

        self.scan.delete()
        tasks.cleanup_orphans()

        self.assertFalse(Finding.objects.filter(pk=only_here.pk).exists())
        self.assertEqual(list(Finding.objects.get(pk=both.pk).runs.all()), [other_run])

    def test_찾은_뒤에_새_점검이_다시_이은_발견은_지우지_않는다(self):
        orphan = self.make_finding('back')
        real_select_for_update = Finding.objects.select_for_update
        selected = []

        # 잠그며 고른 바로 뒤에 다른 점검이 같은 발견을 다시 이은 상황을 만든다. 고른 번호는 그대로 돌려준다.
        def linked_after_select(*args, **kwargs):
            selected.extend(real_select_for_update(*args, **kwargs).filter(runs=None).values_list('pk', flat=True))
            orphan.runs.add(self.run)
            return SimpleNamespace(filter=lambda **_: SimpleNamespace(values_list=lambda *_, **__: list(selected)))

        with patch.object(Finding.objects, 'select_for_update', linked_after_select):
            tasks.cleanup_orphans()

        self.assertEqual(selected, [orphan.pk])
        self.assertTrue(Finding.objects.filter(pk=orphan.pk).exists())

    def test_지워진_발견이_다시_나오면_새로_만든다(self):
        # 정리 작업이 먼저 지운 뒤에 저장하는 경우. 잠근 줄이 지워졌으면 읽히지 않아 새로 만든다.
        self.make_finding('fp-1')
        tasks.cleanup_orphans()

        next_scan = Scan.objects.create(project=self.project, status=Scan.Status.RUNNING)
        running = ModuleRun.objects.create(scan=next_scan, target=self.target, module='secrets', status=ModuleRun.Status.RUNNING)
        with transaction.atomic():
            findings = tasks.save_findings(running, [finding_data('fp-1')])

        self.assertEqual(len(findings), 1)
        self.assertEqual(list(Finding.objects.get(fingerprint='fp-1').runs.all()), [running])


class BeatScheduleTests(TestCase):
    def test_정리_작업을_1분마다_실행하도록_등록되어_있다(self):
        entry = settings.CELERY_BEAT_SCHEDULE['cleanup-stale-scans']
        self.assertEqual(entry['task'], tasks.cleanup_stale_scans.name)
        self.assertEqual(entry['schedule'], 60.0)
        # worker가 꺼져 있던 동안 쌓인 요청은 버린다.
        self.assertEqual(entry['options']['expires'], 60)

    def test_남은_파일과_발견_정리를_하루에_한_번_실행하도록_등록되어_있다(self):
        entry = settings.CELERY_BEAT_SCHEDULE['cleanup-orphans']
        self.assertEqual(entry['task'], tasks.cleanup_orphans.name)
        self.assertEqual(entry['schedule'], 24 * 60 * 60.0)
        self.assertEqual(entry['options']['expires'], 60 * 60)

    def test_자동_점검_확인을_10분마다_실행하도록_등록되어_있다(self):
        entry = settings.CELERY_BEAT_SCHEDULE['start-daily-scans']
        self.assertEqual(entry['task'], tasks.start_daily_scans.name)
        self.assertEqual(entry['schedule'], 10 * 60.0)
        self.assertEqual(entry['options']['expires'], 10 * 60)


SEOUL = ZoneInfo('Asia/Seoul')


def seoul(hour, minute=0, day=24):
    """2026년 12월의 한국 시각"""
    return datetime(2026, 12, day, hour, minute, tzinfo=SEOUL)


def frozen(now):
    """지금 시각을 정해 둔 시각으로 바꾼다. 만들 때 자동으로 들어가는 created_at도 이 시각이 된다."""
    return patch('django.utils.timezone.now', return_value=now)


class StartDailyScansTests(TestCase):
    """매일 자동 의존성 점검(start_daily_scans). beat가 부른 시각을 바꿔 가며 확인한다."""

    def setUp(self):
        self.project = Project.objects.create(name='karaoke')
        self.repo = make_target(self.project, '백엔드')
        patcher = patch('scans.tasks.run_scan')
        self.run_scan = patcher.start()
        self.addCleanup(patcher.stop)

    def check(self, now):
        """그 시각에 확인 작업을 돌리고, 새로 만든 점검들을 돌려준다."""
        before = set(Scan.objects.values_list('pk', flat=True))
        with frozen(now):
            tasks.start_daily_scans()
        return list(Scan.objects.exclude(pk__in=before).order_by('pk'))

    def finish(self, scan, now, status=ModuleRun.Status.PASSED, **fields):
        """worker가 점검을 끝낸 것처럼 바꾼다."""
        scan.runs.update(status=status, finished_at=now, **fields)
        Scan.objects.filter(pk=scan.pk).update(status=Scan.Status.DONE, finished_at=now)

    def make_scan(self, now, module='dependencies', trigger=Scan.Trigger.MANUAL):
        with frozen(now):
            scan = Scan.objects.create(project=self.project, trigger=trigger)
        ModuleRun.objects.create(scan=scan, target=self.repo, module=module)
        return scan

    def test_10시가_되면_의존성_칸만_있는_자동_점검을_시작한다(self):
        make_target(self.project, 'API', 'api')

        self.assertEqual(self.check(seoul(9, 59)), [])
        [scan] = self.check(seoul(10))

        self.assertEqual((scan.trigger, scan.status, scan.source_scan), (Scan.Trigger.AUTO, Scan.Status.QUEUED, None))
        self.assertEqual(list(scan.runs.values_list('target', 'module')), [(self.repo.pk, 'dependencies')])
        self.run_scan.delay.assert_called_once_with(scan.pk)

    def test_저장소가_여러_개여도_프로젝트마다_점검은_하나다(self):
        front = make_target(self.project, '프론트')
        other = Project.objects.create(name='investfeed')
        other_repo = make_target(other)

        scans = self.check(seoul(10))

        self.assertEqual(
            {scan.project_id: list(scan.runs.values_list('target', flat=True)) for scan in scans},
            {self.project.pk: [self.repo.pk, front.pk], other.pk: [other_repo.pk]},
        )

    def test_저장소_대상이_없는_프로젝트는_기록_없이_건너뛴다(self):
        self.repo.delete()
        make_target(self.project, 'API', 'api')

        self.assertEqual(self.check(seoul(10)), [])

    def test_며칠_놓쳤어도_한_번만_한다(self):
        self.finish(self.make_scan(seoul(10, day=19)), seoul(10, 1, day=19))

        [scan] = self.check(seoul(15))
        self.finish(scan, seoul(15, 1))

        self.assertEqual(self.check(seoul(15, 10)), [])
        self.assertEqual(self.check(seoul(23, 50)), [])
        self.assertEqual(len(self.check(seoul(10, day=25))), 1)

    def test_오늘_0시_뒤에_나온_결과가_있으면_직접_실행한_것이라도_하지_않는다(self):
        for status in (ModuleRun.Status.PASSED, ModuleRun.Status.FOUND):
            with self.subTest(status=status):
                Scan.objects.all().delete()
                self.finish(self.make_scan(seoul(0, 0)), seoul(0, 0), status)

                self.assertEqual(self.check(seoul(10)), [])

    def test_어제_나온_결과와_오늘_직접_실행해_실패한_결과는_치지_않는다(self):
        self.finish(self.make_scan(seoul(23, 50, day=23)), seoul(23, 59, day=23))
        self.finish(self.make_scan(seoul(9)), seoul(9, 1), ModuleRun.Status.FAILED)

        self.assertEqual(len(self.check(seoul(10))), 1)

    def test_결과가_이미_있는_저장소는_빼고_점검한다(self):
        front = make_target(self.project, '프론트')
        self.finish(self.make_scan(seoul(9)), seoul(9, 1))

        [scan] = self.check(seoul(10))

        self.assertEqual(list(scan.runs.values_list('target', flat=True)), [front.pk])

    def test_진행_중인_점검이_있으면_끝난_뒤에_다시_본다(self):
        for module, expected in [('dependencies', 0), ('secrets', 1)]:
            with self.subTest(module=module):
                Scan.objects.all().delete()
                manual = self.make_scan(seoul(9, 55), module)
                self.assertEqual(self.check(seoul(10)), [])

                self.finish(manual, seoul(10, 5))

                # 그 점검이 의존성 결과를 냈으면 자동 점검은 필요 없다.
                self.assertEqual(len(self.check(seoul(10, 10))), expected)

    def test_확인하는_사이_사용자가_점검을_시작하면_물러난다(self):
        def user_starts(project, now):
            self.make_scan(now)
            return [self.repo]

        with patch('scans.daily.due_targets', user_starts):
            [scan] = self.check(seoul(10))

        self.assertEqual(scan.trigger, Scan.Trigger.MANUAL)
        self.run_scan.delay.assert_not_called()

    def test_일시적_실패는_1시간_간격으로_하루_3번까지_시도한다(self):
        [first] = self.check(seoul(10))
        self.finish(first, seoul(10, 5), ModuleRun.Status.FAILED, retryable=True)
        self.assertEqual(self.check(seoul(11, 4)), [])

        [second] = self.check(seoul(11, 5))
        self.finish(second, seoul(11, 10), ModuleRun.Status.FAILED, retryable=True)
        [third] = self.check(seoul(12, 10))
        self.finish(third, seoul(12, 15), ModuleRun.Status.FAILED, retryable=True)

        self.assertEqual(self.check(seoul(13, 20)), [])
        # 다음 날에는 다시 처음부터 센다.
        self.assertEqual(self.check(seoul(9, 50, day=25)), [])
        self.assertEqual(len(self.check(seoul(10, day=25))), 1)

    def test_다시_시도해_성공하면_더_하지_않는다(self):
        [first] = self.check(seoul(10))
        self.finish(first, seoul(10, 5), ModuleRun.Status.FAILED, retryable=True)
        [second] = self.check(seoul(11, 10))
        self.finish(second, seoul(11, 15), ModuleRun.Status.FOUND)

        self.assertEqual(self.check(seoul(13)), [])

    def test_일시적_실패한_저장소만_다시_시도한다(self):
        front = make_target(self.project, '프론트')
        [first] = self.check(seoul(10))
        self.finish(first, seoul(10, 5), ModuleRun.Status.FAILED)
        first.runs.filter(target=front).update(retryable=True)

        [second] = self.check(seoul(11, 10))

        self.assertEqual(list(second.runs.values_list('target', flat=True)), [front.pk])

    def test_잠금_파일이_없는_것_같은_실패는_그날_다시_하지_않는다(self):
        [scan] = self.check(seoul(10))
        self.finish(scan, seoul(10, 1), ModuleRun.Status.FAILED)

        self.assertEqual(self.check(seoul(18)), [])
        self.assertEqual(len(self.check(seoul(10, day=25))), 1)

    def test_사용자가_취소한_자동_점검은_그날_다시_하지_않는다(self):
        [scan] = self.check(seoul(10))
        with frozen(seoul(10, 1)):
            scan.cancel()

        self.assertEqual(self.check(seoul(18)), [])
        self.assertEqual(len(self.check(seoul(10, day=25))), 1)

    def test_취소한_점검에_없던_저장소도_그날_다시_하지_않는다(self):
        front = make_target(self.project, '프론트')
        [first] = self.check(seoul(10))
        self.finish(first, seoul(10, 5), ModuleRun.Status.FAILED, retryable=True)
        first.runs.filter(target=front).update(finished_at=seoul(10, 14))
        # 1시간이 지난 백엔드만 다시 시도하는 중에 사용자가 취소한다.
        [second] = self.check(seoul(11, 10))
        self.assertEqual(list(second.runs.values_list('target', flat=True)), [self.repo.pk])
        with frozen(seoul(11, 11)):
            second.cancel()
        make_target(self.project, '나중에 추가한 저장소')

        self.assertEqual(self.check(seoul(11, 20)), [])
        self.assertEqual(len(self.check(seoul(10, day=25))), 1)

    def test_오래_대기해서_시스템이_취소한_자동_점검은_1시간_뒤에_다시_한다(self):
        [scan] = self.check(seoul(10))
        with frozen(seoul(12, 1)), self.assertLogs('scans.tasks', 'WARNING'):
            tasks.cleanup_stale_scans()
        scan.refresh_from_db()
        self.assertEqual(scan.status, Scan.Status.CANCELLED)

        self.assertEqual(self.check(seoul(13)), [])
        self.assertEqual(len(self.check(seoul(13, 1))), 1)

    def test_사용자가_취소한_직접_실행은_자동_점검을_막지_않는다(self):
        scan = self.make_scan(seoul(9, 55))
        with frozen(seoul(9, 56)):
            scan.cancel()

        self.assertEqual(len(self.check(seoul(10))), 1)

    def test_worker에_보내지_못하면_지우고_다음_확인에서_다시_한다(self):
        self.run_scan.delay.side_effect = OSError('redis 연결 실패')
        # 시도한 횟수에 들어가지 않으므로 세 번 넘게 실패해도 계속 다시 한다.
        for minute in (0, 10, 20, 30):
            with self.assertLogs('scans.tasks', 'ERROR'):
                self.assertEqual(self.check(seoul(10, minute)), [])

        self.run_scan.delay.side_effect = None
        self.assertEqual(len(self.check(seoul(10, 40))), 1)

    def test_한_프로젝트에서_오류가_나도_나머지는_계속한다(self):
        other = Project.objects.create(name='investfeed')
        make_target(other)

        def broken(project, now):
            if project == self.project:
                raise KeyError('path')
            return due_targets(project, now)

        with patch('scans.daily.due_targets', broken), self.assertLogs('scans.tasks', 'ERROR'):
            [scan] = self.check(seoul(10))

        self.assertEqual(scan.project, other)


class StartDailyScansOverlapTests(TransactionTestCase):
    """확인 작업 두 개가 실제로 동시에 도는 경우. 잠금은 연결(스레드)이 둘이어야 확인할 수 있어서, 트랜잭션으로 감싸지 않는 테스트를 쓴다."""

    def test_겹쳐_돌아도_점검은_하나만_만든다(self):
        project = Project.objects.create(name='karaoke')
        make_target(project)
        both_started = threading.Barrier(2)
        calls = []

        def slow_due_targets(project, now):
            targets = due_targets(project, now)
            calls.append(targets)
            if len(calls) == 2:
                # 뒤에 온 쪽이 대상을 고른 뒤 만들기 전에, 앞에서 만든 점검이 끝날 시간을 준다.
                time.sleep(0.5)
            return targets

        def finish_at_once(scan):
            # 잠금 파일이 없는 저장소처럼 시작하자마자 실패로 끝난 점검. 진행 중이 아니라서 DB 제약은 새 점검을 막지 않는다.
            scan.runs.update(status=ModuleRun.Status.FAILED, finished_at=timezone.now())
            Scan.objects.filter(pk=scan.pk).update(status=Scan.Status.DONE)

        def check():
            both_started.wait()
            try:
                tasks.start_daily_scans()
            finally:
                connection.close()

        with (
            frozen(seoul(10)), patch('scans.daily.due_targets', slow_due_targets),
            patch('scans.tasks.send_scan', finish_at_once),
        ):
            threads = [threading.Thread(target=check) for _ in range(2)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()

        self.assertEqual(Scan.objects.count(), 1)


class RunCommandTests(TestCase):
    """도구 실행과 멈추기. 실제 프로세스를 띄워서 확인한다."""

    def setUp(self):
        self.module = ScanModule()
        # 확인 간격과 멈출 때 기다리는 시간을 줄여서 테스트가 빨리 끝나게 한다.
        for name, value in [('CANCEL_CHECK_INTERVAL', 0.1), ('STOP_GRACE', 0.5)]:
            patcher = patch(f'scans.modules.base.{name}', value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def python(self, code):
        return [sys.executable, '-c', code]

    def test_도구의_출력과_종료_코드를_돌려준다(self):
        result = self.module.run_command(self.python('import sys; print("ok"); sys.exit(3)'), never_cancelled)

        self.assertEqual((result.returncode, result.stdout.strip()), (3, b'ok'))

    def test_취소되면_도구를_멈춘다(self):
        started = time.monotonic()
        with self.assertRaises(Cancelled):
            self.module.run_command(self.python('import time; time.sleep(30)'), lambda: True)

        self.assertLess(time.monotonic() - started, 5)

    def test_끝내라는_신호를_무시하는_도구는_강제로_끝낸다(self):
        code = 'import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)'
        started = time.monotonic()
        with self.assertRaises(Cancelled):
            self.module.run_command(self.python(code), lambda: True)

        self.assertLess(time.monotonic() - started, 5)

    def test_도구가_띄운_하위_프로세스까지_멈춘다(self):
        # 하위 프로세스(sleep)가 출력 통로를 물려받는다. 도구만 멈추면 sleep이 끝날 때까지 기다리게 된다.
        code = 'import subprocess, time; subprocess.Popen(["sleep", "30"]); time.sleep(30)'
        started = time.monotonic()
        with self.assertRaises(Cancelled):
            self.module.run_command(self.python(code), lambda: True)

        self.assertLess(time.monotonic() - started, 5)

    def test_취소를_확인하다_오류가_나도_도구를_멈춘다(self):
        def broken():
            raise RuntimeError('DB 연결 끊김')

        started = time.monotonic()
        with self.assertRaisesMessage(RuntimeError, 'DB 연결 끊김'):
            self.module.run_command(self.python('import time; time.sleep(30)'), broken)

        self.assertLess(time.monotonic() - started, 5)

    def test_제한_시간을_넘기면_멈추고_실패한다(self):
        self.module.timeout = 0.3

        with self.assertRaisesMessage(ScanError, '제한 시간') as error:
            self.module.run_command(self.python('import time; time.sleep(30)'), never_cancelled)

        self.assertTrue(error.exception.retryable)

    def test_고른_파일만_도구에_열린_채로_물려준다(self):
        with tempfile.TemporaryFile() as file:
            code = self.python(f'import os; os.fstat({file.fileno()})')

            self.assertEqual(self.module.run_command(code, never_cancelled, pass_fds=(file.fileno(),)).returncode, 0)
            self.assertNotEqual(self.module.run_command(code, never_cancelled).returncode, 0)

    def test_없는_도구는_실패한다(self):
        with self.assertRaisesMessage(ScanError, '설치되어 있지 않습니다'):
            self.module.run_command(['no-such-tool'], never_cancelled)


def fake_github_token():
    """GitHub 토큰 모양의 가짜 값. 실제 키를 코드에 두지 않으려고 실행할 때마다 새로 만든다."""
    return 'ghp_' + ''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))


class SecretsModuleTests(TestCase):
    """컨테이너에 설치한 gitleaks를 실제로 실행한다. 저장소는 임시 폴더에 새로 만든다."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name) / 'repo'
        self.repo.mkdir()
        self.module = SecretsModule()

    def git(self, *args):
        subprocess.run(['git', '-C', str(self.repo), *args], check=True, capture_output=True)

    def commit(self, files):
        for name, content in files.items():
            (self.repo / name).write_text(content)
        self.git('init', '-q')
        self.git('add', '.')
        self.git('-c', 'user.name=selfspar', '-c', 'user.email=selfspar@example.com', 'commit', '-q', '-m', 'test')

    def run_module(self):
        return self.module.run(Target(kind='repo', config={'path': str(self.repo)}), never_cancelled)

    def test_커밋한_토큰을_찾고_결과에는_값을_가려서_남긴다(self):
        token = fake_github_token()
        self.commit({'settings.py': f'GITHUB_TOKEN = "{token}"\n'})

        result = self.run_module()

        self.assertEqual(len(result.findings), 1)
        self.assertNotIn(token, result.raw_output.decode())
        self.assertIn('REDACTED', result.raw_output.decode())
        self.assertRegex(result.tool_version, r'\d+\.\d+\.\d+')

    def test_찾은_결과를_발견으로_바꾸고_근거에는_값을_가린다(self):
        token = fake_github_token()
        self.commit({'settings.py': f'GITHUB_TOKEN = "{token}"\n'})

        finding = self.run_module().findings[0]

        self.assertEqual(finding.severity, 'critical')
        self.assertEqual(finding.location, 'settings.py:1')
        self.assertTrue(finding.fingerprint)
        self.assertTrue(finding.rule_id)
        self.assertIn('REDACTED', finding.evidence)
        self.assertNotIn(token, finding.evidence)
        self.assertNotIn(token, str(finding.extra))
        self.assertEqual(set(finding.extra), {'commit', 'date'})

    def test_토큰이_없으면_0개다(self):
        self.commit({'README.md': '# 안녕하세요\n'})

        self.assertEqual(self.run_module().findings, [])

    def test_커밋하지_않은_파일은_보지_않는다(self):
        self.commit({'README.md': '# 안녕하세요\n'})
        (self.repo / '.env').write_text(f'GITHUB_TOKEN={fake_github_token()}\n')

        self.assertEqual(self.run_module().findings, [])

    def test_값이_가려지지_않은_결과는_저장하지_않고_실패한다(self):
        leak = {
            'RuleID': 'github-pat', 'Description': 'GitHub token', 'File': 'settings.py', 'StartLine': 1,
            'Match': 'GITHUB_TOKEN = "ghp_진짜값"', 'Secret': 'ghp_진짜값', 'Fingerprint': 'abc:settings.py:github-pat:1',
        }

        with self.assertRaisesMessage(ScanError, '가려지지 않은 값'):
            self.module.to_finding(leak)

    def test_긴_근거_줄은_앞부분만_남긴다(self):
        leak = {
            'RuleID': 'generic-api-key', 'File': 'a.min.js', 'StartLine': 1, 'Match': 'x' * 1000 + 'REDACTED',
            'Secret': 'REDACTED', 'Fingerprint': 'abc:a.min.js:generic-api-key:1',
        }

        finding = self.module.to_finding(leak)

        self.assertEqual(len(finding.evidence), SecretsModule.EVIDENCE_LIMIT)
        # 설명이 없으면 규칙 이름을 제목으로 쓴다.
        self.assertEqual(finding.title, 'generic-api-key')

    def test_폴더가_없으면_실패한다(self):
        with self.assertRaisesMessage(ScanError, '저장소 폴더를 찾을 수 없습니다'):
            self.module.run(Target(kind='repo', config={'path': '/no/such/repo'}), never_cancelled)

    def test_git_저장소가_아니면_실패한다(self):
        # gitleaks만 돌리면 이 경우 '유출 없음'으로 끝난다. 점검 전에 막아야 한다.
        with self.assertRaisesMessage(ScanError, 'git 저장소로 읽지 못했습니다'):
            self.run_module()

    def test_저장소_대상에만_해당한다(self):
        self.assertTrue(self.module.applies_to(Target(kind='repo')))
        for kind in ['domain', 'api', 'apk', 'cloud']:
            with self.subTest(kind=kind):
                self.assertFalse(self.module.applies_to(Target(kind=kind)))


# 실제 trivy(0.76.2)가 lodash 4.17.20 하나만 든 package-lock.json에서 낸 결과. 설명·참고 링크 같은 긴 칸만 덜어 냈다.
TRIVY_NPM_REPORT = (Path(__file__).parent / 'testdata' / 'trivy-npm.json').read_bytes()
TRIVY_VERSION_OUTPUT = json.dumps({
    'Version': '0.76.2',
    'VulnerabilityDB': {'Version': 2, 'UpdatedAt': '2026-11-20T07:09:47.681202359Z'},
}).encode()


class DependenciesModuleTests(TestCase):
    """trivy 실행은 가짜로 바꾸고, 실제 trivy가 낸 결과 파일을 넘겨서 해석·검사만 확인한다.
    실제 trivy 실행은 맨 아래 DependenciesModuleIntegrationTests에서 따로 한다."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name)
        # 결과 파일(fixture)과 맞춰 저장소에 잠금 파일 하나를 둔다. 잠금 파일이 없으면 trivy 전에 실패한다.
        (self.repo / 'package-lock.json').write_text('{}')
        self.module = DependenciesModule()
        self.report = TRIVY_NPM_REPORT
        self.commands = []
        # 실제 취약점 DB 폴더 대신 임시 폴더를 쓴다. 진행 중인 진짜 점검의 trivy 잠금을 기다리지 않게 한다.
        cache = tempfile.TemporaryDirectory()
        self.addCleanup(cache.cleanup)
        self.cache_dir = Path(cache.name)
        settings_patch = override_settings(SELFSPAR_TRIVY_CACHE_DIR=self.cache_dir)
        settings_patch.enable()
        self.addCleanup(settings_patch.disable)

    def fake_run_command(self, args, cancelled, pass_fds=()):
        """trivy fs는 --output 자리에 결과 파일을 쓰고, trivy version은 버전 JSON을 출력한 것처럼 꾸민다."""
        self.commands.append(args)
        if args[1] == 'fs':
            Path(args[args.index('--output') + 1]).write_bytes(self.report)
            return subprocess.CompletedProcess(args, 0, b'', b'')
        return subprocess.CompletedProcess(args, 0, TRIVY_VERSION_OUTPUT, b'')

    def run_module(self):
        with patch.object(self.module, 'run_command', side_effect=self.fake_run_command):
            return self.module.run(Target(kind='repo', config={'path': str(self.repo)}), never_cancelled)

    def test_취약점마다_발견_하나로_바꾼다(self):
        result = self.run_module()

        self.assertEqual([f.rule_id for f in result.findings], ['CVE-2021-23337', 'CVE-2026-4800', 'CVE-2020-28500', 'CVE-2025-13465'])
        finding = result.findings[0]
        self.assertEqual(finding.fingerprint, 'package-lock.json:lodash:4.17.20:CVE-2021-23337')
        self.assertEqual(finding.title, 'nodejs-lodash: command injection via template')
        self.assertEqual(finding.severity, 'high')
        self.assertEqual(finding.location, 'package-lock.json')
        self.assertEqual(finding.evidence, 'lodash 4.17.20 → 4.17.21에서 고침')
        self.assertEqual(finding.extra, {
            'package': 'lodash', 'installed_version': '4.17.20', 'fixed_version': '4.17.21',
            'url': 'https://avd.aquasec.com/nvd/cve-2021-23337',
        })
        self.assertEqual(result.findings[2].severity, 'medium')

    def test_원본_결과와_도구_버전_DB_날짜를_남긴다(self):
        result = self.run_module()

        self.assertEqual(result.raw_output, TRIVY_NPM_REPORT)
        self.assertEqual(result.tool_version, '0.76.2 (DB 2026-11-20)')

    def test_취약점만_보고_사용_통계와_버전_확인_접속을_끈다(self):
        self.run_module()

        fs = self.commands[0]
        self.assertEqual(fs[:3], ['trivy', 'fs', str(self.repo)])
        self.assertEqual(fs[fs.index('--scanners') + 1], 'vuln')
        self.assertEqual(fs[fs.index('--cache-dir') + 1], str(self.cache_dir))
        self.assertIn('--disable-telemetry', fs)
        self.assertIn('--skip-version-check', fs)

    def test_취약점이_없는_잠금_파일은_0개다(self):
        self.report = json.dumps({'Results': [{'Target': 'package-lock.json', 'Class': 'lang-pkgs'}]}).encode()

        self.assertEqual(self.run_module().findings, [])

    def test_의존성이_없는_잠금_파일은_trivy_결과가_비어도_0개다(self):
        # 실제 trivy는 패키지가 하나도 없는 잠금 파일을 결과에서 뺀다(0.76.2에서 확인).
        self.report = json.dumps({'SchemaVersion': 2, 'ArtifactType': 'filesystem'}).encode()

        self.assertEqual(self.run_module().findings, [])

    def test_잠금_파일이_하나도_없으면_trivy를_돌리지_않고_실패한다(self):
        # 점검할 것이 없었던 것이지 안전한 것이 아니다.
        (self.repo / 'package-lock.json').unlink()
        (self.repo / 'README.md').write_text('# 안녕하세요\n')

        with self.assertRaisesMessage(ScanError, '의존성 잠금 파일'):
            self.run_module()
        self.assertEqual(self.commands, [])

    def test_gradle_lockfile이_없는_Gradle_프로젝트가_있으면_trivy를_돌리지_않고_실패한다(self):
        (self.repo / 'build.gradle.kts').write_text('plugins { java }\n')
        (self.repo / 'api').mkdir()
        (self.repo / 'api' / 'build.gradle.kts').write_text('plugins { java }\n')

        with self.assertRaisesMessage(ScanError, '잠금 파일이 없어 의존성을 확인할 수 없는 프로젝트가 있습니다') as error:
            self.run_module()

        self.assertIn('. (build.gradle.kts), api (build.gradle.kts)', str(error.exception))
        self.assertEqual(self.commands, [])

    def test_잠금_파일이_없는_npm_Python_프로젝트도_실패한다(self):
        # 루트에 잠금 파일이 있으면 아래 폴더까지 인정되므로, 잠금 파일을 옆 폴더로 옮긴다.
        (self.repo / 'other').mkdir()
        (self.repo / 'package-lock.json').rename(self.repo / 'other' / 'package-lock.json')
        (self.repo / 'web').mkdir()
        (self.repo / 'web' / 'package.json').write_text(json.dumps({'dependencies': {'react': '^19.0.0'}}))
        (self.repo / 'ai').mkdir()
        (self.repo / 'ai' / 'pyproject.toml').write_text('[project]\nname = "ai"\ndependencies = ["fastapi"]\n')

        with self.assertRaisesMessage(ScanError, 'ai (pyproject.toml), web (package.json)'):
            self.run_module()

    def test_의존성이_없는_목록_파일과_상위_폴더의_잠금_파일은_괜찮다(self):
        # 스크립트만 있는 package.json, 도구 설정만 있는 pyproject.toml은 잠금 파일이 필요 없다.
        (self.repo / 'tools').mkdir()
        (self.repo / 'tools' / 'package.json').write_text(json.dumps({'scripts': {'lint': 'eslint .'}}))
        (self.repo / 'tools' / 'pyproject.toml').write_text('[tool.ruff]\nline-length = 120\n')
        # 모노레포는 잠금 파일이 맨 위(여기서는 저장소 루트의 package-lock.json)에 하나만 있다.
        (self.repo / 'packages' / 'ui').mkdir(parents=True)
        (self.repo / 'packages' / 'ui' / 'package.json').write_text(json.dumps({'dependencies': {'react': '^19.0.0'}}))

        self.assertEqual(len(self.run_module().findings), 4)

    def test_긴_경로는_칸_길이에_맞춰_줄인다(self):
        finding = self.module.to_finding('a/' * 300 + 'package-lock.json', {
            'VulnerabilityID': 'CVE-2021-23337', 'PkgName': 'lodash', 'InstalledVersion': '4.17.20',
        })

        self.assertRegex(finding.fingerprint, r'^sha256:[0-9a-f]{64}$')
        self.assertEqual(len(finding.location), 500)

    def test_gradle_lockfile이_있으면_점검한다(self):
        (self.repo / 'build.gradle.kts').write_text('plugins { java }\n')
        (self.repo / 'gradle.lockfile').write_text('empty=\n')

        self.assertEqual(len(self.run_module().findings), 4)

    def test_빌드_결과물_폴더의_Gradle_파일은_보지_않는다(self):
        for skipped in ['node_modules/some-lib', 'build/tmp', 'buildSrc']:
            (self.repo / skipped).mkdir(parents=True)
            (self.repo / skipped / 'build.gradle').write_text('')

        self.assertEqual(len(self.run_module().findings), 4)

    def test_고친_버전이_없으면_근거에_그렇게_적는다(self):
        finding = self.module.to_finding('uv.lock', {
            'VulnerabilityID': 'CVE-2026-0001', 'PkgName': 'requests', 'InstalledVersion': '2.0.0', 'Severity': 'UNKNOWN',
        })

        self.assertEqual(finding.evidence, 'requests 2.0.0 (아직 고친 버전 없음)')
        self.assertEqual(finding.extra['fixed_version'], '')
        # 점수가 아직 없는 취약점은 '정보'로 둔다. 제목이 없으면 취약점 번호를 쓴다.
        self.assertEqual(finding.severity, 'info')
        self.assertEqual(finding.title, 'CVE-2026-0001')

    def test_trivy가_실패하면_실패한다(self):
        def failing(args, cancelled, pass_fds=()):
            return subprocess.CompletedProcess(args, 1, b'', b'FATAL failed to download vulnerability DB')

        with patch.object(self.module, 'run_command', side_effect=failing):
            with self.assertRaisesMessage(ScanError, 'failed to download vulnerability DB'):
                self.module.run(Target(kind='repo', config={'path': str(self.repo)}), never_cancelled)

    def test_DB_받기_실패와_시간_초과만_다시_해_볼_만한_실패다(self):
        # 실제 trivy 0.76.2가 낸 오류 문구
        for stderr, retryable in [
            (b'FATAL Fatal error run error: init error: DB error: failed to download vulnerability DB: OCI artifact error', True),
            (b'FATAL Fatal error run error: fs scan error: scan error: context deadline exceeded', True),
            (b'fatal error: fault [signal SIGSEGV: segmentation violation]', False),
        ]:
            with self.subTest(stderr=stderr):
                result = subprocess.CompletedProcess([], 1, b'', stderr)
                with patch.object(self.module, 'run_command', return_value=result):
                    with self.assertRaises(ScanError) as error:
                        self.module.run(Target(kind='repo', config={'path': str(self.repo)}), never_cancelled)

                self.assertEqual(error.exception.retryable, retryable)

    def test_다른_점검이_trivy를_쓰는_중이면_끝날_때까지_기다린다(self):
        checks = []

        with open(self.cache_dir / 'selfspar.lock', 'w') as other, patch('scans.modules.dependencies.LOCK_CHECK_INTERVAL', 0):
            fcntl.flock(other, fcntl.LOCK_EX)

            def cancelled():
                # 기다리는 동안 취소 확인이 불린다(살아 있다는 신호도 남는다). 두 번째 확인 때 다른 점검이 끝난다.
                self.assertEqual(self.commands, [])
                checks.append(1)
                if len(checks) == 2:
                    fcntl.flock(other, fcntl.LOCK_UN)
                return False

            with patch.object(self.module, 'run_command', side_effect=self.fake_run_command):
                result = self.module.run(Target(kind='repo', config={'path': str(self.repo)}), cancelled)

        self.assertEqual((len(checks), len(result.findings)), (2, 4))

    def test_worker가_죽어도_trivy가_남아_있으면_잠금이_풀리지_않는다(self):
        with trivy_lock(self.cache_dir, never_cancelled) as lock_fd:
            # 잠금 파일을 물려받은 trivy 대신 잠시 도는 명령을 띄운다.
            left_over = subprocess.Popen(['sleep', '30'], pass_fds=(lock_fd,))
        self.addCleanup(left_over.wait)
        self.addCleanup(left_over.kill)

        # worker 쪽 파일은 닫혔지만 남은 trivy가 쥐고 있어서, 다음 점검은 기다린다(여기서는 취소될 때까지).
        with self.assertRaises(Cancelled), trivy_lock(self.cache_dir, lambda: True):
            pass

        left_over.kill()
        left_over.wait()
        with trivy_lock(self.cache_dir, lambda: True):
            pass

    def test_trivy에_잠금_파일을_물려준다(self):
        with patch.object(self.module, 'run_command', side_effect=self.fake_run_command) as run_command:
            self.module.run(Target(kind='repo', config={'path': str(self.repo)}), never_cancelled)

        self.assertEqual(len(run_command.call_args_list[0].kwargs['pass_fds']), 1)

    def test_기다리는_동안_취소되면_trivy를_돌리지_않는다(self):
        with open(self.cache_dir / 'selfspar.lock', 'w') as other:
            fcntl.flock(other, fcntl.LOCK_EX)
            with patch.object(self.module, 'run_command', side_effect=self.fake_run_command), self.assertRaises(Cancelled):
                self.module.run(Target(kind='repo', config={'path': str(self.repo)}), lambda: True)

        self.assertEqual(self.commands, [])

    def test_폴더가_없으면_실패하고_다시_해_볼_만한_실패가_아니다(self):
        with self.assertRaisesMessage(ScanError, '저장소 폴더를 찾을 수 없습니다') as error:
            self.module.run(Target(kind='repo', config={'path': '/no/such/repo'}), never_cancelled)

        self.assertFalse(error.exception.retryable)

    def test_저장소_대상에만_해당한다(self):
        self.assertTrue(self.module.applies_to(Target(kind='repo')))
        for kind in ['domain', 'api', 'apk', 'cloud']:
            with self.subTest(kind=kind):
                self.assertFalse(self.module.applies_to(Target(kind=kind)))


@unittest.skipUnless(
    os.environ.get('SELFSPAR_TRIVY_INTEGRATION') == '1',
    '실제 trivy 실행은 취약점 DB를 내려받아야 해서 SELFSPAR_TRIVY_INTEGRATION=1일 때만 한다.',
)
class DependenciesModuleIntegrationTests(TestCase):
    """worker에 설치한 trivy를 실제로 실행한다. 처음에는 취약점 DB(내려받기 약 135MB, 풀면 약 1.8GB)를 받는다."""

    def test_취약한_lodash를_찾는다(self):
        with tempfile.TemporaryDirectory() as repo:
            (Path(repo) / 'package-lock.json').write_text(json.dumps({
                'name': 'sample', 'version': '1.0.0', 'lockfileVersion': 3, 'requires': True,
                'packages': {
                    '': {'name': 'sample', 'version': '1.0.0', 'dependencies': {'lodash': '4.17.20'}},
                    'node_modules/lodash': {'version': '4.17.20'},
                },
            }))

            result = DependenciesModule().run(Target(kind='repo', config={'path': repo}), never_cancelled)

        self.assertIn('package-lock.json:lodash:4.17.20:CVE-2021-23337', [f.fingerprint for f in result.findings])
        self.assertRegex(result.tool_version, r'^\d+\.\d+\.\d+ \(DB \d{4}-\d{2}-\d{2}\)$')


# 보안 헤더를 모두 갖춘 HTML 응답
SAFE_HTML_HEADERS = [
    ('content-type', 'text/html; charset=utf-8'),
    ('content-security-policy', "default-src 'self'; frame-ancestors 'none'"),
    ('x-content-type-options', 'nosniff'),
    ('strict-transport-security', 'max-age=31536000; includeSubDomains'),
]
REDIRECT_TO_HTTPS = (301, [('location', 'https://example.com/')])


def certificate_error():
    """인증서가 만료된 서버에 접속했을 때 httpx가 내는 오류와 같은 모양. 원인(__cause__)에 ssl 오류가 이어져 있다."""
    cause = ssl.SSLCertVerificationError(1, '[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed')
    cause.verify_message = 'certificate has expired'
    error = httpx.ConnectError('certificate verify failed')
    error.__cause__ = cause
    return error


class HeadersModuleTests(TestCase):
    """실제 네트워크 대신 httpx.MockTransport가 주소마다 정해 둔 응답을 돌려준다. 정하지 않은 주소는 접속이 거부된다."""

    def setUp(self):
        self.module = HeadersModule()
        # 주소 → (상태 코드, 헤더 목록) 또는 일으킬 예외
        self.routes = {}
        self.requested = []
        self.module.transport = httpx.MockTransport(self.handle)

    def handle(self, request):
        # 주소의 # 뒤는 서버로 보내지 않는다.
        url = str(request.url.copy_with(fragment=None))
        self.requested.append(url)
        route = self.routes.get(url)
        if route is None:
            raise httpx.ConnectError('connection refused', request=request)
        if isinstance(route, Exception):
            raise route
        status, headers = route
        return httpx.Response(status, headers=headers, request=request)

    def target(self, url='https://example.com/', kind='domain', environment='prod'):
        key = 'url' if kind == 'domain' else 'base_url'
        return Target(kind=kind, environment=environment, config={key: url})

    def run_module(self, target=None):
        return self.module.run(target or self.target(), never_cancelled)

    def rules(self, result):
        return {finding.fingerprint: finding.severity for finding in result.findings}

    def test_스테이징_운영의_도메인_API_대상에만_해당한다(self):
        for environment in ['staging', 'prod']:
            for kind in ['domain', 'api']:
                with self.subTest(environment=environment, kind=kind):
                    self.assertTrue(self.module.applies_to(Target(kind=kind, environment=environment)))
        # 로컬 개발 서버에는 배포 때 붙는 헤더·HTTPS가 없다.
        self.assertFalse(self.module.applies_to(Target(kind='domain', environment='local')))
        for kind in ['repo', 'apk', 'cloud']:
            with self.subTest(kind=kind):
                self.assertFalse(self.module.applies_to(Target(kind=kind, environment='prod')))

    def test_보안_설정을_갖춘_페이지는_발견이_없다(self):
        self.routes['https://example.com/'] = (200, SAFE_HTML_HEADERS)
        self.routes['http://example.com/'] = REDIRECT_TO_HTTPS

        result = self.run_module()

        self.assertEqual(result.findings, [])
        self.assertEqual(self.requested, ['https://example.com/', 'http://example.com/'])
        self.assertIn('httpx', result.tool_version)
        raw = json.loads(result.raw_output)
        self.assertEqual([request['status'] for request in raw['requests']], [200, 301])

    def test_헤더가_없는_HTML_페이지는_규칙마다_발견을_남긴다(self):
        self.routes['https://example.com/'] = (200, [('content-type', 'text/html')])

        result = self.run_module()

        # http 포트가 닫혀 있으면 http로 들어올 길이 없어서 https 전환은 문제가 아니다.
        self.assertEqual(self.rules(result), {
            'csp-missing': 'medium',
            'clickjacking-missing': 'medium',
            'nosniff-missing': 'low',
            'hsts-missing': 'low',
        })
        csp = result.findings[0]
        self.assertEqual((csp.title, csp.location), ('CSP 헤더 없음', 'https://example.com/'))
        self.assertEqual(csp.extra, {'url': 'https://www.zaproxy.org/docs/alerts/10038/'})

    def test_X_Frame_Options나_frame_ancestors가_있으면_클릭재킹_발견이_없다(self):
        cases = {
            'X-Frame-Options': [('x-frame-options', 'SAMEORIGIN'), ('content-security-policy', "default-src 'self'")],
            'frame-ancestors': [('content-security-policy', "frame-ancestors 'self'")],
        }
        for name, headers in cases.items():
            with self.subTest(name):
                self.routes['https://example.com/'] = (200, [('content-type', 'text/html'), *headers])

                result = self.run_module()

                self.assertNotIn('clickjacking-missing', self.rules(result))
                self.assertNotIn('csp-missing', self.rules(result))

    def test_API의_JSON_응답은_CSP와_클릭재킹을_보지_않고_캐시_저장을_본다(self):
        target = self.target('https://api.example.com/', kind='api')
        headers = [
            ('content-type', 'application/json'),
            ('x-content-type-options', 'nosniff'),
            ('strict-transport-security', 'max-age=31536000'),
        ]
        self.routes['https://api.example.com/'] = (401, headers)

        self.assertEqual(self.rules(self.run_module(target)), {'api-cache-allowed': 'info'})

        self.routes['https://api.example.com/'] = (401, [*headers, ('cache-control', 'no-store')])
        self.assertEqual(self.run_module(target).findings, [])

    def test_배포한_서버가_http로만_응답하면_높음이다(self):
        headers = [*SAFE_HTML_HEADERS[:3], ('set-cookie', 'sid=abc; HttpOnly; SameSite=Lax')]
        self.routes['http://example.com/'] = (200, headers)

        result = self.run_module(self.target('http://example.com/'))

        # HSTS와 쿠키 Secure는 https 응답에만 의미가 있어서 따로 알리지 않는다.
        self.assertEqual(self.rules(result), {'https-not-used': 'high'})
        self.assertEqual(self.requested, ['http://example.com/'])

    def test_http로_접속해도_https로_넘어가지_않으면_보통이다(self):
        self.routes['https://example.com/'] = (200, SAFE_HTML_HEADERS)
        self.routes['http://example.com/'] = (200, [('content-type', 'text/html')])

        result = self.run_module()

        self.assertEqual(self.rules(result), {'http-not-redirected': 'medium'})
        self.assertEqual(result.findings[0].evidence, 'http://example.com/ → 200')

    def test_http로_등록해도_https로_넘어가면_괜찮고_다시_확인하지_않는다(self):
        self.routes['http://example.com/'] = REDIRECT_TO_HTTPS
        self.routes['https://example.com/'] = (200, SAFE_HTML_HEADERS)

        result = self.run_module(self.target('http://example.com/'))

        self.assertEqual(result.findings, [])
        self.assertEqual(self.requested, ['http://example.com/', 'https://example.com/'])

    def test_쿠키_옵션이_없으면_쿠키마다_발견을_남기고_값은_저장하지_않는다(self):
        self.routes['https://example.com/'] = (200, [
            *SAFE_HTML_HEADERS,
            ('set-cookie', 'sessionid=SESSION-VALUE-123; Path=/'),
            ('set-cookie', 'theme=dark; Secure; HttpOnly; SameSite=Strict'),
            # 지우는 쿠키는 보지 않는다.
            ('set-cookie', 'old=; Max-Age=0'),
            ('x-auth-token', 'TOKEN-VALUE-456'),
        ])

        result = self.run_module()

        self.assertEqual(self.rules(result), {
            'cookie-no-httponly:sessionid': 'low',
            'cookie-no-secure:sessionid': 'low',
            'cookie-no-samesite:sessionid': 'low',
        })
        self.assertEqual(result.findings[0].evidence, 'sessionid=***; Path=/')
        self.assertEqual(result.findings[0].title, '쿠키에 HttpOnly 옵션 없음: sessionid')
        for secret in ['SESSION-VALUE-123', 'TOKEN-VALUE-456']:
            self.assertNotIn(secret, result.raw_output.decode())
            self.assertFalse(any(secret in finding.evidence for finding in result.findings))

    def test_같은_호스트_안의_이동은_따라가고_이동_응답의_쿠키도_본다(self):
        self.routes['https://example.com/'] = (302, [('location', '/login'), ('set-cookie', 'sid=x; Secure; HttpOnly')])
        self.routes['https://example.com/login'] = (200, SAFE_HTML_HEADERS)

        result = self.run_module()

        self.assertEqual(self.rules(result), {'cookie-no-samesite:sid': 'low'})
        self.assertEqual(result.findings[0].location, 'https://example.com/login')

    def test_다른_사이트로_가는_이동은_따라가지_않고_이동_주소의_쿼리는_저장하지_않는다(self):
        login = 'https://accounts.example.net/auth?client_id=abc&state=STATE-VALUE-789'
        self.routes['https://example.com/'] = (302, [('location', login), *SAFE_HTML_HEADERS[2:]])

        result = self.run_module()

        self.assertEqual(result.findings, [])
        self.assertFalse(any('accounts.example.net' in url for url in self.requested))
        self.assertNotIn('STATE-VALUE-789', result.raw_output.decode())

    def test_다른_사이트로_넘기는_이동_응답에는_페이지_규칙을_보지_않는다(self):
        # nginx 기본 301처럼 이동 응답에도 content-type: text/html이 붙는다. 브라우저는 이 본문을 그리지 않는다.
        moved = (301, [('location', 'https://www.example.com/'), ('content-type', 'text/html')])
        self.routes['http://example.com/'] = moved
        self.routes['https://example.com/'] = (301, [*moved[1], SAFE_HTML_HEADERS[3]])

        for url in ['http://example.com/', 'https://example.com/']:
            with self.subTest(url):
                self.assertEqual(self.run_module(self.target(url)).findings, [])

        # 다른 사이트라도 http 주소로 넘기면 여전히 https를 쓰지 않는 것이다.
        self.routes['http://example.com/'] = (301, [('location', 'http://www.example.com/')])
        self.assertEqual(self.rules(self.run_module(self.target('http://example.com/'))), {'https-not-used': 'high'})

    def test_오류_응답은_클릭재킹과_nosniff를_보지_않고_CSP는_본다(self):
        self.routes['https://example.com/'] = (404, [('content-type', 'text/html'), SAFE_HTML_HEADERS[3]])

        result = self.run_module()

        self.assertEqual(self.rules(result), {'csp-missing': 'medium'})

    def test_웹_대상이_오류로_답하면_헤더가_있어도_확인하지_못한_것이다(self):
        # 오류 페이지의 헤더는 앞단 서버나 프레임워크가 따로 붙인 것일 수 있다.
        self.routes['https://example.com/'] = (403, SAFE_HTML_HEADERS)

        result = self.run_module()

        self.assertEqual(result.findings, [])
        for rule_id in ['csp-missing', 'clickjacking-missing', 'nosniff-missing', 'cookie-no-secure', 'x-powered-by']:
            self.assertIn(rule_id, result.unchecked_rules)
        self.assertNotIn('http-not-redirected', result.unchecked_rules)
        self.assertEqual(json.loads(result.raw_output)['unchecked_rules'], sorted(result.unchecked_rules))

    def test_API가_오류로_답하면_헤더가_없는_규칙만_확인하지_못한_것이다(self):
        # API 기본 주소는 늘 401인 경우가 많다. 헤더를 붙여 고쳤으면 해결됨으로 바뀌어야 한다.
        target = self.target(kind='api')
        self.routes['https://example.com/'] = (401, [('content-type', 'application/json')])
        self.assertEqual(
            self.run_module(target).unchecked_rules, {'csp-missing', 'clickjacking-missing', 'nosniff-missing'},
        )

        self.routes['https://example.com/'] = (401, [('content-type', 'application/json'), *SAFE_HTML_HEADERS[1:]])
        self.assertEqual(self.run_module(target).unchecked_rules, set())

    def test_이동_응답이나_http로_끝나면_보지_못한_규칙을_알린다(self):
        self.routes['https://example.com/'] = (302, [('location', 'https://login.example.net/')])
        self.assertEqual(
            self.run_module().unchecked_rules, {'csp-missing', 'clickjacking-missing', 'nosniff-missing'},
        )

        self.routes['http://example.com/'] = (200, SAFE_HTML_HEADERS)
        self.assertEqual(
            self.run_module(self.target('http://example.com/')).unchecked_rules,
            {'hsts-missing', 'cookie-no-secure', 'http-not-redirected', 'certificate-invalid'},
        )

    def unchecked(self, result):
        """확인하지 못한 규칙 묶음을 (원인, 규칙 이름 목록)으로 줄인다."""
        return [(group['reason'], [rule['id'] for rule in group['rules']]) for group in result.unchecked]

    def test_모두_확인했으면_확인하지_못한_규칙_묶음이_없다(self):
        self.routes['https://example.com/'] = (200, SAFE_HTML_HEADERS)
        self.routes['http://example.com/'] = REDIRECT_TO_HTTPS

        self.assertEqual(self.run_module().unchecked, [])

    def test_다른_사이트로_넘어가면_넘어간_주소와_등록_안내를_보여_준다(self):
        self.routes['https://example.com/'] = (302, [('location', 'https://login.example.net/authorize?code=abc#token=x')])

        result = self.run_module()

        # 심각한 규칙부터, 같은 심각도는 이름순이다.
        self.assertEqual(self.unchecked(result), [('redirect', ['clickjacking-missing', 'csp-missing', 'nosniff-missing'])])
        group = result.unchecked[0]
        # 넘어간 주소의 쿼리·# 뒤는 비밀이 섞일 수 있어서 뺀다.
        self.assertEqual(group['message'], '다른 주소(https://login.example.net/authorize)로 넘어가 페이지를 볼 수 없었습니다.')
        self.assertEqual(group['hint'], '로그인 없이 열리는 최종 주소를 대상 주소로 등록하세요.')
        self.assertEqual(group['rules'][0], {
            'id': 'clickjacking-missing', 'title': '클릭재킹 방지 헤더 없음', 'severity': 'medium', 'severity_label': '보통',
        })

    def test_http에서_다른_사이트의_https로_넘어가면_https_규칙도_확인하지_못한_것이다(self):
        self.routes['http://example.com/'] = (301, [('location', 'https://www.example.com/')])

        result = self.run_module(self.target('http://example.com/'))

        self.assertEqual(result.findings, [])
        self.assertEqual(self.unchecked(result), [
            ('redirect', ['clickjacking-missing', 'csp-missing', 'nosniff-missing']),
            ('no_https', ['certificate-invalid', 'http-not-redirected', 'cookie-no-secure', 'hsts-missing']),
        ])
        self.assertEqual(result.unchecked[1]['hint'], '')

    def test_웹_대상이_오류로_답하면_원인과_안내를_보여_준다(self):
        self.routes['https://example.com/'] = (403, [*SAFE_HTML_HEADERS, ('x-powered-by', 'Express')])

        result = self.run_module()

        [(reason, rules)] = self.unchecked(result)
        self.assertEqual(reason, 'error_response')
        # API 대상에만 보는 규칙과, 발견으로 나와 확인한 규칙은 넣지 않는다.
        self.assertNotIn('api-cache-allowed', rules)
        self.assertNotIn('x-powered-by', rules)
        self.assertIn('csp-missing', rules)
        group = result.unchecked[0]
        self.assertEqual(group['message'], '403 오류로 답해 실제 페이지를 볼 수 없었습니다: https://example.com/')
        self.assertEqual(group['hint'], '로그인 없이 200으로 열리는 주소를 등록하거나, 점검 요청이 차단되지 않았는지 확인하세요.')

    def test_API가_JSON_오류로_답하면_CSP와_클릭재킹은_보여_주지_않는다(self):
        # 200 JSON이었어도 보지 않는 규칙이다. 해결됨으로 바뀌지 않게 하는 것만 남긴다.
        target = self.target(kind='api')
        self.routes['https://example.com/'] = (401, [('content-type', 'application/json')])

        result = self.run_module(target)

        self.assertIn('csp-missing', result.unchecked_rules)
        self.assertEqual(self.unchecked(result), [('error_response', ['nosniff-missing'])])
        self.assertEqual(result.unchecked[0]['hint'], '')

        self.routes['https://example.com/'] = (401, [('content-type', 'application/json'), *SAFE_HTML_HEADERS[1:]])
        self.assertEqual(self.run_module(target).unchecked, [])

    def test_인증서를_믿을_수_없으면_나머지_규칙을_확인하지_못했다고_보여_준다(self):
        self.routes['https://example.com/'] = certificate_error()

        [(reason, rules)] = self.unchecked(self.run_module())

        self.assertEqual(reason, 'certificate')
        self.assertIn('csp-missing', rules)
        self.assertNotIn('certificate-invalid', rules)
        self.assertNotIn('api-cache-allowed', rules)
        # https로 접속하다 난 오류라 HTTPS를 쓰는 것은 안다.
        self.assertNotIn('https-not-used', rules)
        [(_, api_rules)] = self.unchecked(self.run_module(self.target(kind='api')))
        self.assertIn('api-cache-allowed', api_rules)

    def test_API가_다른_사이트로_넘어가면_응답_형식과_상관없이_모두_확인하지_못한_것이다(self):
        for headers in [[], [('content-type', 'text/html')], [('content-type', 'application/json')]]:
            with self.subTest(headers=headers):
                self.routes['https://example.com/'] = (302, [('location', 'https://login.example.net/'), *headers])
                self.assertEqual(
                    self.unchecked(self.run_module(self.target(kind='api'))),
                    [('redirect', ['clickjacking-missing', 'csp-missing', 'nosniff-missing'])],
                )

    def test_API가_HTML_오류로_답하면_클릭재킹을_확인하지_못한_것이다(self):
        self.routes['https://example.com/'] = (404, [('content-type', 'text/html'), *SAFE_HTML_HEADERS[2:]])

        result = self.run_module(self.target(kind='api'))

        # CSP는 오류 페이지에서도 보므로 발견으로 나온다.
        self.assertIn('csp-missing', self.rules(result))
        self.assertEqual(self.unchecked(result), [('error_response', ['clickjacking-missing'])])

    def test_http로만_답하면_발견과_함께_https_규칙을_확인하지_못했다고_알린다(self):
        self.routes['http://example.com/'] = (200, SAFE_HTML_HEADERS)

        result = self.run_module(self.target('http://example.com/'))

        self.assertEqual(self.rules(result), {'https-not-used': 'high'})
        self.assertEqual(
            self.unchecked(result),
            [('no_https', ['certificate-invalid', 'http-not-redirected', 'cookie-no-secure', 'hsts-missing'])],
        )

    def test_오류_응답의_쿠키가_발견으로_나와도_쿠키_규칙은_확인하지_못한_것이다(self):
        self.routes['https://example.com/'] = (403, [*SAFE_HTML_HEADERS, ('set-cookie', 'block=1; Secure; HttpOnly')])

        result = self.run_module()

        self.assertEqual(self.rules(result), {'cookie-no-samesite:block': 'low'})
        [(_, rules)] = self.unchecked(result)
        self.assertIn('cookie-no-samesite', rules)

    def test_넘어간_주소의_계정_정보는_지우고_긴_주소는_자른다(self):
        self.routes['https://example.com/'] = (302, [('location', 'https://user:pass@login.example.net/' + 'a' * 2000)])

        message = self.run_module().unchecked[0]['message']

        self.assertNotIn('pass', message)
        self.assertIn('https://login.example.net/aaa', message)
        self.assertLess(len(message), 600)

    def test_같은_헤더가_두_번_붙어도_값이_맞으면_통과한다(self):
        # nginx add_header와 Spring Security가 같은 헤더를 함께 붙이는 경우
        headers = [
            ('content-type', 'text/html'), ('content-security-policy', "default-src 'self'"),
            ('x-content-type-options', 'nosniff'), ('x-content-type-options', 'nosniff'), SAFE_HTML_HEADERS[3],
        ]
        cases = {
            '한 줄': [('x-frame-options', 'DENY, DENY')],
            '두 줄': [('x-frame-options', 'DENY'), ('x-frame-options', 'deny')],
        }
        for name, frame_options in cases.items():
            with self.subTest(name):
                self.routes['https://example.com/'] = (200, [*headers, *frame_options])
                self.assertEqual(self.run_module().findings, [])

        # ALLOW-FROM은 지금 브라우저가 지원하지 않는다.
        self.routes['https://example.com/'] = (200, [*headers, ('x-frame-options', 'ALLOW-FROM https://a.example')])
        self.assertEqual(self.rules(self.run_module()), {'clickjacking-missing': 'medium'})

    def test_저장하는_주소와_헤더에서_비밀이_섞일_수_있는_부분을_뺀다(self):
        self.routes['https://example.com/?invite=INVITE-1'] = (302, [
            ('location', '/login;jsessionid=SESSION-2?next=QUERY-3#access_token=FRAGMENT-4'),
        ])
        self.routes['https://example.com/login;jsessionid=SESSION-2?next=QUERY-3'] = (200, [
            *SAFE_HTML_HEADERS,
            ('x-api-key', 'APIKEY-5'),
            ('refresh', '0; url=/next?ids=1,2&token=REFRESH-6'),
            ('content-location', '/login;jsessionid=CONTENT-8'),
            # 이름 없이 값만 있는 쿠키
            ('set-cookie', 'NAMELESS-7; Secure; HttpOnly; SameSite=Lax'),
        ])

        result = self.run_module(self.target('https://example.com/?invite=INVITE-1'))

        raw = result.raw_output.decode()
        for secret in ['INVITE-1', 'SESSION-2', 'QUERY-3', 'FRAGMENT-4', 'APIKEY-5', 'REFRESH-6', 'NAMELESS-7', 'CONTENT-8']:
            with self.subTest(secret):
                self.assertNotIn(secret, raw)
        self.assertEqual(json.loads(raw)['target_url'], 'https://example.com/')
        self.assertEqual(page_location(httpx.URL('https://user:PASSWORD@example.com/a')), 'https://example.com/a')
        self.assertEqual(page_location(httpx.URL('https://example.com/a%3Fb;jsessionid=S/c')), 'https://example.com/a%3Fb/c')

    def test_httpx가_요청_주소를_로그로_남기지_않는다(self):
        # httpx는 전체 주소를 INFO로 남긴다. worker는 INFO부터 출력한다.
        self.assertFalse(logging.getLogger('httpx').isEnabledFor(logging.INFO))

    def test_이동_주소가_올바르지_않으면_이유를_알리고_실패한다(self):
        # 잘못된 포트, 호스트도 /도 없는 주소, 잘못된 국제화 도메인. httpx가 내는 오류 종류가 서로 다르다.
        for location in ['https://example.com:abc/', 'https:login', 'myapp:callback', 'https://xn--a/']:
            with self.subTest(location):
                self.routes['https://example.com/'] = (302, [('location', location)])
                message = '이동 주소(Location)가 올바르지 않아 따라갈 수 없습니다: https://example.com/'
                with self.assertRaisesMessage(ScanError, message):
                    self.run_module()

    def test_이동이_아닌_응답의_잘못된_Location은_가리고_계속_점검한다(self):
        self.routes['https://example.com/'] = (200, [*SAFE_HTML_HEADERS, ('location', 'https://example.com:abc/')])

        result = self.run_module()

        self.assertEqual(result.findings, [])
        self.assertIn(['location', '***'], json.loads(result.raw_output)['requests'][0]['headers'])

    def test_서버_장애_응답이면_결과를_남기지_않고_실패한다(self):
        # 이상 없음으로 끝내면 안 나온 기존 발견이 '해결됨'으로 바뀐다.
        self.routes['https://example.com/'] = (503, [('content-type', 'text/plain')])

        with self.assertRaisesMessage(ScanError, '서버가 오류로 응답해 점검하지 못했습니다: https://example.com/ (503)'):
            self.run_module()

    def test_http로_서비스하지_않으면_괜찮고_답이_늦으면_실패한다(self):
        self.routes['https://example.com/'] = (200, SAFE_HTML_HEADERS)
        cases = {
            '방화벽이 답하지 않음': httpx.ConnectTimeout('timed out'),
            'nginx return 444': httpx.RemoteProtocolError('Server disconnected without sending a response.'),
            '연결을 강제로 끊음': httpx.ReadError('Connection reset by peer'),
        }
        for name, error in cases.items():
            with self.subTest(name):
                self.routes['http://example.com/'] = error
                self.assertEqual(self.run_module().findings, [])

        self.routes['http://example.com/'] = httpx.ReadTimeout('timed out')
        with self.assertRaisesMessage(ScanError, '10초 안에 응답이 없습니다: http://example.com/'):
            self.run_module()

    def test_http가_오류로_답해도_https로_넘기지_않은_것이다(self):
        self.routes['https://example.com/'] = (200, SAFE_HTML_HEADERS)
        self.routes['http://example.com/'] = (503, [])

        self.assertEqual(self.rules(self.run_module()), {'http-not-redirected': 'medium'})

    def test_등록한_주소의_호스트가_잘못되면_이유를_알리고_실패한다(self):
        with self.assertRaisesMessage(ScanError, '등록한 주소가 올바르지 않습니다'):
            self.run_module(self.target('https://xn--a/'))

    def test_인증서를_믿을_수_없으면_높음_발견_하나만_남긴다(self):
        self.routes['https://example.com/'] = certificate_error()

        result = self.run_module()

        self.assertEqual(self.rules(result), {'certificate-invalid': 'high'})
        self.assertEqual(result.findings[0].evidence, 'certificate has expired')
        # 헤더를 받지 못했으므로 나머지 규칙은 확인하지 못했다.
        self.assertIn('csp-missing', result.unchecked_rules)
        self.assertNotIn('certificate-invalid', result.unchecked_rules)

        # http로 등록했어도 실패한 https 주소를 위치로 남긴다.
        self.routes['http://example.com/'] = REDIRECT_TO_HTTPS
        result = self.run_module(self.target('http://example.com/'))
        self.assertEqual(result.findings[0].location, 'https://example.com/')

    def test_접속하지_못하면_실패한다(self):
        with self.assertRaisesMessage(ScanError, '접속하지 못했습니다: https://example.com/'):
            self.run_module()

        self.routes['https://example.com/'] = httpx.ReadTimeout('timed out')
        with self.assertRaisesMessage(ScanError, '10초 안에 응답이 없습니다: https://example.com/'):
            self.run_module()

    def test_localhost_주소면_컨테이너_안이라는_것을_알려_준다(self):
        with self.assertRaisesMessage(ScanError, 'localhost가 내 컴퓨터가 아니라 컨테이너 자신입니다'):
            self.run_module(self.target('http://localhost:8080/', environment='staging'))

    def test_이동이_너무_많으면_실패한다(self):
        self.routes['https://example.com/'] = (302, [('location', '/')])

        with self.assertRaisesMessage(ScanError, '주소 이동이 5번을 넘어 멈췄습니다'):
            self.run_module()
        self.assertEqual(len(self.requested), 6)

    def test_서버_버전과_X_Powered_By를_알린다(self):
        self.routes['https://example.com/'] = (200, [
            *SAFE_HTML_HEADERS, ('server', 'nginx/1.18.0'), ('x-powered-by', 'Express'),
        ])

        self.assertEqual(self.rules(self.run_module()), {'server-version': 'low', 'x-powered-by': 'low'})

        # 버전 없이 이름만 있으면 알리지 않는다.
        self.routes['https://example.com/'] = (200, [*SAFE_HTML_HEADERS, ('server', 'nginx')])
        self.assertEqual(self.run_module().findings, [])

    def test_취소되면_요청을_보내지_않는다(self):
        with self.assertRaises(Cancelled):
            self.module.run(self.target(), lambda: True)
        self.assertEqual(self.requested, [])


class VerdictTests(TestCase):
    """환경 단계별 판정 계산(scans/verdicts.py)"""

    def setUp(self):
        self.project = Project.objects.create(name='karaoke')
        self.local = make_target(self.project, '로컬')
        self.now = timezone.now()

    # run이라는 이름은 unittest가 테스트를 실행하는 메서드(TestCase.run)라서 쓰면 안 된다.
    def make_run(self, module, status=ModuleRun.Status.PASSED, days_ago=1, target=None, unchecked=()):
        """그 칸을 days_ago일 전에 끝낸 점검 결과 하나를 만든다."""
        scan = Scan.objects.create(project=self.project, status=Scan.Status.DONE)
        finished = self.now - timedelta(days=days_ago)
        return ModuleRun.objects.create(
            scan=scan, target=target or self.local, module=module, status=status, started_at=finished, finished_at=finished,
            unchecked=list(unchecked),
        )

    def unchecked(self, *rules):
        """확인하지 못한 규칙 묶음 하나. rules는 (규칙 이름, 심각도)들이다."""
        return {
            'reason': 'redirect', 'message': '다른 주소로 넘어갔습니다.', 'hint': '',
            'rules': [{'id': rule_id, 'title': rule_id, 'severity': severity, 'severity_label': ''} for rule_id, severity in rules],
        }

    def prod_web(self):
        """로컬 단계를 통과시켜 두고 운영 웹 대상을 만든다. 운영 판정은 앞 단계가 통과해야 통과할 수 있다."""
        self.pass_all()
        return Target.objects.create(
            project=self.project, name='운영 웹', kind='domain', environment='prod', config={'url': 'https://example.com'},
        )

    def pass_all(self, target=None, days_ago=1):
        self.make_run('secrets', target=target, days_ago=days_ago)
        self.make_run('dependencies', target=target, days_ago=days_ago)

    def finding(self, severity, status=Finding.Status.OPEN, module='dependencies', target=None, fingerprint=None, rule_id='r'):
        until = timezone.localdate() + timedelta(days=5) if status == Finding.Status.RISK_ACCEPTED else None
        return Finding.objects.create(
            target=target or self.local, module=module, fingerprint=fingerprint or f'{severity}-{status}-{module}',
            rule_id=rule_id, title='t', severity=severity, location='a:1', status=status, accepted_until=until,
        )

    def verdict(self, stage='local'):
        return {item['environment']: item for item in verdicts.project_verdicts(self.project, self.now)}[stage]

    def test_모든_칸이_7일_안에_통과하면_통과이고_없는_단계는_따로_표시한다(self):
        self.pass_all()

        result = {item['environment']: item for item in verdicts.project_verdicts(self.project, self.now)}

        self.assertEqual((result['local']['status'], result['local']['status_label']), ('passed', '통과'))
        self.assertEqual(result['local']['reasons'], [])
        self.assertEqual([cell['module'] for cell in result['local']['cells']], ['secrets', 'dependencies'])
        self.assertEqual((result['staging']['status'], result['staging']['status_label']), ('unused', '사용 안 함'))
        self.assertEqual((result['prod']['status'], result['prod']['status_label']), ('no_targets', '대상 없음'))

    def test_점검하지_않은_칸이_있으면_불가다(self):
        self.make_run('secrets')

        verdict = self.verdict()

        self.assertEqual(verdict['status'], 'blocked')
        self.assertEqual(verdict['reasons'], ['점검하지 않은 칸 1개: 로컬 · 의존성 취약점'])
        [_, dependencies] = verdict['cells']
        self.assertEqual((dependencies['status'], dependencies['status_label'], dependencies['scan_id']), ('none', '점검 안 함', None))

    def test_최신_결과가_실패면_불가이고_다시_통과하면_통과다(self):
        self.make_run('secrets')
        self.make_run('dependencies', days_ago=3)
        self.make_run('dependencies', ModuleRun.Status.FAILED, days_ago=2)

        self.assertEqual(self.verdict()['reasons'], ['실패한 칸 1개: 로컬 · 의존성 취약점'])

        again = self.make_run('dependencies', days_ago=1)
        verdict = self.verdict()
        self.assertEqual(verdict['status'], 'passed')
        self.assertEqual(verdict['cells'][1]['run_id'], again.pk)

    def test_취소된_칸은_결과로_치지_않는다(self):
        self.make_run('secrets')
        passed = self.make_run('dependencies', days_ago=3)
        self.make_run('dependencies', ModuleRun.Status.CANCELLED, days_ago=1)

        verdict = self.verdict()

        self.assertEqual(verdict['status'], 'passed')
        self.assertEqual(verdict['cells'][1]['run_id'], passed.pk)

    def test_취소된_결과만_있으면_점검하지_않은_칸이다(self):
        self.make_run('secrets')
        self.make_run('dependencies', ModuleRun.Status.CANCELLED)

        self.assertEqual(self.verdict()['reasons'], ['점검하지 않은 칸 1개: 로컬 · 의존성 취약점'])

    def test_진행_중인_칸은_결과로_치지_않는다(self):
        self.pass_all(days_ago=2)
        scan = Scan.objects.create(project=self.project, status=Scan.Status.RUNNING)
        ModuleRun.objects.create(scan=scan, target=self.local, module='secrets', status=ModuleRun.Status.RUNNING, started_at=self.now)

        verdict = self.verdict()

        self.assertEqual(verdict['status'], 'passed')
        self.assertEqual(verdict['cells'][0]['status'], 'passed')

    def test_딱_7일_된_결과는_아직_유효하다(self):
        self.pass_all(days_ago=7)

        self.assertEqual(self.verdict()['status'], 'passed')

    def test_칸이_끝난_시각을_다른_API와_같은_형식으로_보낸다(self):
        self.pass_all()

        finished_at = self.verdict()['cells'][0]['finished_at']

        # 설정한 시간대(Asia/Seoul)로 바꾼 ISO 형식이다.
        self.assertTrue(finished_at.endswith('+09:00'), finished_at)

    def test_이_단계의_칸이_아닌_모듈의_발견은_세지_않는다(self):
        self.pass_all()
        self.finding(Finding.Severity.CRITICAL, module='없어진_모듈')

        self.assertEqual(self.verdict()['status'], 'passed')

    def test_결과가_7일_지나면_불가다(self):
        self.make_run('secrets', days_ago=8)
        self.make_run('dependencies', days_ago=6)

        verdict = self.verdict()

        self.assertEqual(verdict['reasons'], ['결과가 7일 지난 칸 1개: 로컬 · 시크릿 유출'])
        self.assertEqual([cell['stale'] for cell in verdict['cells']], [True, False])

    def test_보통_이상_미해결_발견이_있으면_불가다(self):
        self.pass_all()
        self.finding(Finding.Severity.CRITICAL, module='secrets')
        self.finding(Finding.Severity.MEDIUM)

        self.assertEqual(self.verdict()['reasons'], ['미해결 발견 2건 (치명 1, 보통 1)'])

    def test_오탐_위험_수용_해결됨은_막지_않는다(self):
        self.pass_all()
        self.finding(Finding.Severity.CRITICAL, Finding.Status.FALSE_POSITIVE)
        self.finding(Finding.Severity.MEDIUM, Finding.Status.RISK_ACCEPTED)
        self.finding(Finding.Severity.HIGH, Finding.Status.FIXED)

        self.assertEqual(self.verdict()['status'], 'passed')

    def test_낮음과_정보_미해결은_경고만_보여_준다(self):
        self.pass_all()
        self.finding(Finding.Severity.LOW)
        self.finding(Finding.Severity.INFO)

        verdict = self.verdict()

        self.assertEqual(verdict['status'], 'passed')
        self.assertEqual(verdict['warnings'], ['참고: 낮음·정보 미해결 발견 2건은 배포를 막지 않습니다.'])

    def test_다른_단계_대상의_발견은_그_단계에만_센다(self):
        prod = make_target(self.project, '운영 저장소')
        Target.objects.filter(pk=prod.pk).update(environment=Target.Environment.PROD)
        self.pass_all()
        self.pass_all(target=prod)
        self.finding(Finding.Severity.HIGH, target=prod)

        self.assertEqual(self.verdict('local')['status'], 'passed')
        self.assertEqual(self.verdict('prod')['reasons'], ['미해결 발견 1건 (높음 1)'])

    def test_대상은_있는데_점검할_모듈이_없으면_불가다(self):
        self.pass_all()
        # apk를 점검하는 모듈은 아직 없다.
        Target.objects.create(project=self.project, name='앱', kind='apk', environment='prod', config={'path': '/app.apk'})

        verdict = self.verdict('prod')

        self.assertEqual(verdict['status'], 'blocked')
        self.assertEqual(verdict['reasons'], ['이 단계에서 점검할 수 있는 모듈이 없습니다.'])
        self.assertEqual(verdict['cells'], [])

    def test_앞_단계가_통과하지_못하면_다음_단계도_불가다(self):
        prod = make_target(self.project, '운영 저장소')
        Target.objects.filter(pk=prod.pk).update(environment=Target.Environment.PROD)
        self.make_run('secrets')
        self.pass_all(target=prod)

        # 스테이징을 쓰지 않으면 운영의 앞 단계는 로컬이다.
        self.assertEqual(self.verdict('prod')['reasons'], ['앞 단계(로컬)가 통과하지 못했습니다.'])

        staging = make_target(self.project, '스테이징 저장소')
        Target.objects.filter(pk=staging.pk).update(environment=Target.Environment.STAGING)
        self.make_run('dependencies')
        self.make_run('secrets', target=staging)

        # 로컬은 통과, 스테이징은 의존성 칸을 안 돌려 불가. 운영은 스테이징을 본다.
        self.assertEqual(self.verdict('local')['status'], 'passed')
        self.assertEqual(self.verdict('prod')['reasons'], ['앞 단계(스테이징)가 통과하지 못했습니다.'])

    def test_다른_프로젝트의_결과와_발견은_섞지_않는다(self):
        self.pass_all()
        other = Project.objects.create(name='investfeed')
        other_target = make_target(other)
        scan = Scan.objects.create(project=other, status=Scan.Status.DONE)
        ModuleRun.objects.create(
            scan=scan, target=other_target, module='secrets', status=ModuleRun.Status.FAILED, finished_at=self.now,
        )
        self.finding(Finding.Severity.CRITICAL, target=other_target)

        self.assertEqual(self.verdict()['status'], 'passed')

    def test_운영_웹_대상은_보안_헤더_칸으로_판정한다(self):
        self.pass_all()
        web = Target.objects.create(
            project=self.project, name='운영 웹', kind='domain', environment='prod', config={'url': 'https://example.com'},
        )
        self.make_run('headers', target=web)
        self.finding(Finding.Severity.MEDIUM, module='headers', target=web)

        verdict = self.verdict('prod')

        self.assertEqual([cell['module'] for cell in verdict['cells']], ['headers'])
        self.assertEqual(verdict['reasons'], ['미해결 발견 1건 (보통 1)'])

    def test_보통_이상_규칙을_확인하지_못한_칸이_있으면_불가다(self):
        web = self.prod_web()
        group = self.unchecked(('csp-missing', 'medium'), ('nosniff-missing', 'low'))
        self.make_run('headers', target=web, unchecked=[group])

        verdict = self.verdict('prod')

        self.assertEqual(verdict['status'], 'blocked')
        self.assertEqual(verdict['reasons'], ['보통 이상 규칙을 확인하지 못한 칸 1개: 운영 웹 · 보안 헤더'])
        self.assertEqual(verdict['warnings'], [])
        # 화면의 '일부 확인 못 함' 표시에 쓴다.
        self.assertEqual(verdict['cells'][0]['unchecked'], [group])

    def test_낮음_정보_규칙만_확인하지_못했으면_경고만_보여_준다(self):
        web = self.prod_web()
        self.make_run('headers', target=web, unchecked=[self.unchecked(('nosniff-missing', 'low'), ('api-cache-allowed', 'info'))])

        verdict = self.verdict('prod')

        self.assertEqual(verdict['status'], 'passed')
        self.assertEqual(
            verdict['warnings'], ['참고: 낮음·정보 규칙만 확인하지 못한 칸 1개는 배포를 막지 않습니다: 운영 웹 · 보안 헤더'],
        )

    def test_오탐_위험_수용으로_정한_규칙은_확인하지_못해도_막지_않는다(self):
        web = self.prod_web()
        group = self.unchecked(('csp-missing', 'medium'), ('clickjacking-missing', 'medium'))
        self.make_run('headers', target=web, unchecked=[group])
        self.finding(Finding.Severity.MEDIUM, Finding.Status.RISK_ACCEPTED, 'headers', web, rule_id='csp-missing')
        self.assertEqual(self.verdict('prod')['status'], 'blocked')

        self.finding(Finding.Severity.MEDIUM, Finding.Status.FALSE_POSITIVE, 'headers', web, rule_id='clickjacking-missing')
        verdict = self.verdict('prod')

        self.assertEqual(verdict['status'], 'passed')
        self.assertEqual(verdict['warnings'], [])
        # 확인하지 못한 것은 사실이라 칸에는 그대로 보여 준다.
        self.assertEqual(verdict['cells'][0]['unchecked'], [group])

    def test_다른_대상에서_정한_오탐은_이_대상의_판정에_쓰지_않는다(self):
        web = self.prod_web()
        other = Target.objects.create(
            project=self.project, name='관리자 웹', kind='domain', environment='prod', config={'url': 'https://admin.example.com'},
        )
        self.make_run('headers', target=web, unchecked=[self.unchecked(('csp-missing', 'medium'))])
        self.make_run('headers', target=other)
        self.finding(Finding.Severity.MEDIUM, Finding.Status.FALSE_POSITIVE, 'headers', other, rule_id='csp-missing')

        self.assertEqual(
            self.verdict('prod')['reasons'], ['보통 이상 규칙을 확인하지 못한 칸 1개: 운영 웹 · 보안 헤더'],
        )

    def test_다른_이유로_막힌_칸도_확인하지_못한_이유를_함께_적는다(self):
        web = self.prod_web()
        self.make_run('headers', target=web, days_ago=8, unchecked=[self.unchecked(('csp-missing', 'medium'))])

        self.assertEqual(self.verdict('prod')['reasons'], [
            '결과가 7일 지난 칸 1개: 운영 웹 · 보안 헤더',
            '보통 이상 규칙을 확인하지 못한 칸 1개: 운영 웹 · 보안 헤더',
        ])

    def test_판정은_칸의_최신_결과에서_확인하지_못한_규칙만_본다(self):
        web = self.prod_web()
        self.make_run('headers', target=web, days_ago=2, unchecked=[self.unchecked(('csp-missing', 'medium'))])
        self.make_run('headers', target=web, days_ago=1)

        verdict = self.verdict('prod')

        self.assertEqual(verdict['status'], 'passed')
        self.assertEqual(verdict['cells'][0]['unchecked'], [])

    def test_목록용_요약은_단계별_결과만_담는다(self):
        self.pass_all()

        self.assertEqual(
            verdicts.verdict_summary(self.project, self.now), {'local': 'passed', 'staging': 'unused', 'prod': 'no_targets'},
        )
