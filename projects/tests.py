from cryptography.fernet import Fernet, InvalidToken
from django.contrib.auth import get_user_model
from django.db import connection
from django.test import Client, TestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse

from . import crypto
from .models import Project, Target, TestAccount


class ProjectListApiTests(TestCase):
    def setUp(self):
        self.url = reverse('api_project_list')
        self.user = get_user_model().objects.create_user('tester', password='correct-horse-battery')

    def test_로그인하지_않으면_403이고_데이터를_주지_않는다(self):
        Project.objects.create(name='investfeed')

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, 403)
        self.assertNotContains(response, 'investfeed', status_code=403)

    def test_프로젝트_목록을_JSON으로_돌려준다(self):
        self.client.force_login(self.user)
        project = Project.objects.create(name='investfeed', description='금융', stack=['Spring Boot', 'Kotlin'])
        Target.objects.create(project=project, name='운영 API', kind='api', environment='prod')

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response['Content-Type'], 'application/json')
        item = response.json()[0]
        self.assertEqual(item['id'], project.pk)
        self.assertEqual(item['name'], 'investfeed')
        self.assertEqual(item['description'], '금융')
        self.assertEqual(item['stack'], ['Spring Boot', 'Kotlin'])
        self.assertEqual(item['target_count'], 1)
        self.assertIn('created_at', item)
        # 운영 API 대상은 보안 헤더 칸을 아직 점검하지 않아 불가, 로컬은 대상이 없다.
        self.assertEqual(item['verdicts'], {'local': 'no_targets', 'staging': 'unused', 'prod': 'blocked'})

    def test_프로젝트가_늘어도_판정_때문에_쿼리가_늘지_않는다(self):
        self.client.force_login(self.user)

        def add_project(name):
            project = Project.objects.create(name=name)
            Target.objects.create(project=project, name='로컬', kind='repo', environment='local', config={'path': '/repo'})

        add_project('하나')
        with CaptureQueriesContext(connection) as one:
            self.client.get(self.url)
        add_project('둘')
        add_project('셋')
        with CaptureQueriesContext(connection) as three:
            response = self.client.get(self.url)

        self.assertEqual(len(response.json()), 3)
        self.assertEqual(len(three), len(one))

    def test_최근_등록한_프로젝트부터_돌려준다(self):
        self.client.force_login(self.user)
        Project.objects.create(name='먼저 등록')
        Project.objects.create(name='나중 등록')

        response = self.client.get(self.url)

        self.assertEqual([item['name'] for item in response.json()], ['나중 등록', '먼저 등록'])


class ProjectCreateApiTests(TestCase):
    def setUp(self):
        self.url = reverse('api_project_list')
        self.user = get_user_model().objects.create_user('tester', password='correct-horse-battery')
        self.client.force_login(self.user)

    def create(self, data, client=None):
        return (client or self.client).post(self.url, data, content_type='application/json')

    def test_등록하면_201이고_저장된다(self):
        response = self.create({
            'name': 'investfeed',
            'description': '금융 피드 서비스',
            'stack': ['Spring Boot', 'React'],
        })

        self.assertEqual(response.status_code, 201)
        project = Project.objects.get()
        self.assertEqual(project.name, 'investfeed')
        self.assertEqual(project.description, '금융 피드 서비스')
        self.assertEqual(project.stack, ['Spring Boot', 'React'])
        body = response.json()
        self.assertEqual(body['id'], project.pk)
        self.assertEqual(body['name'], 'investfeed')
        self.assertEqual(body['stack'], ['Spring Boot', 'React'])
        self.assertEqual(body['target_count'], 0)
        self.assertIn('created_at', body)

    def test_이름만_입력해도_등록된다(self):
        response = self.create({'name': 'purefi'})

        self.assertEqual(response.status_code, 201)
        self.assertEqual(Project.objects.get(name='purefi').stack, [])

    def test_기술_스택의_빈_칸과_중복은_정리한다(self):
        response = self.create({'name': 'investfeed', 'stack': ['  Django ', '', '   ', 'django', 'React', 'react ']})

        self.assertEqual(response.status_code, 201)
        self.assertEqual(Project.objects.get().stack, ['Django', 'React'])

    def test_기술_이름이_50자를_넘으면_400이다(self):
        self.assertEqual(self.create({'name': 'ok', 'stack': ['a' * 50]}).status_code, 201)

        response = self.create({'name': 'too-long', 'stack': ['b' * 51]})

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()['stack'], ['기술 이름은 50자 이하로 입력하세요.'])

    def test_기술_스택은_20개까지다(self):
        stack = [f'tech{i}' for i in range(21)]
        self.assertEqual(self.create({'name': 'ok', 'stack': stack[:20]}).status_code, 201)

        response = self.create({'name': 'too-many', 'stack': stack})

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()['stack'], ['기술 스택은 20개까지 입력할 수 있습니다.'])

    def test_기술_스택이_목록이_아니면_400이다(self):
        response = self.create({'name': 'investfeed', 'stack': 'Spring Boot, React'})

        self.assertEqual(response.status_code, 400)
        self.assertIn('stack', response.json())
        self.assertFalse(Project.objects.exists())

    def test_이름이_비면_400이다(self):
        for data in ({}, {'name': ''}, {'name': '   '}):
            with self.subTest(data=data):
                response = self.create(data)

                self.assertEqual(response.status_code, 400)
                self.assertEqual(response.json()['name'], ['이름을 입력하세요.'])
        self.assertFalse(Project.objects.exists())

    def test_이름이_같으면_400이다(self):
        Project.objects.create(name='investfeed')

        response = self.create({'name': 'investfeed'})

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()['name'], ['같은 이름의 프로젝트가 이미 있습니다.'])
        self.assertEqual(Project.objects.count(), 1)

    def test_이름이_100자를_넘으면_400이다(self):
        self.assertEqual(self.create({'name': 'a' * 100}).status_code, 201)

        response = self.create({'name': 'b' * 101})

        self.assertEqual(response.status_code, 400)
        self.assertIn('name', response.json())
        self.assertEqual(Project.objects.count(), 1)

    def test_읽기_전용_칸은_보내도_무시된다(self):
        response = self.create({
            'name': 'investfeed',
            'id': 999,
            'target_count': 5,
            'created_at': '2000-01-01T00:00:00Z',
        })

        self.assertEqual(response.status_code, 201)
        project = Project.objects.get()
        self.assertNotEqual(project.pk, 999)
        self.assertNotEqual(project.created_at.year, 2000)
        self.assertEqual(response.json()['target_count'], 0)

    def test_로그인하지_않으면_403이고_저장되지_않는다(self):
        self.client.logout()

        response = self.create({'name': 'investfeed'})

        self.assertEqual(response.status_code, 403)
        self.assertFalse(Project.objects.exists())

    def test_CSRF_토큰_없이_보내면_403이고_저장되지_않는다(self):
        # 테스트 클라이언트는 기본으로 CSRF 검사를 건너뛰어서, 검사를 켠 클라이언트로 확인한다.
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.user)

        response = self.create({'name': 'investfeed'}, client=client)

        self.assertEqual(response.status_code, 403)
        self.assertFalse(Project.objects.exists())


class ProjectDetailApiTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user('tester', password='correct-horse-battery')
        self.client.force_login(self.user)
        self.project = Project.objects.create(name='investfeed', description='금융', stack=['Spring Boot'])

    def get(self, pk):
        return self.client.get(reverse('api_project_detail', args=[pk]))

    def test_프로젝트와_대상_목록을_돌려준다(self):
        Target.objects.create(
            project=self.project, name='운영 API', kind='api', environment='prod',
            config={'base_url': 'https://api.example.com', 'token_location': 'header'},
        )

        response = self.get(self.project.pk)

        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data['id'], self.project.pk)
        self.assertEqual(data['name'], 'investfeed')
        self.assertEqual(data['description'], '금융')
        self.assertEqual(data['stack'], ['Spring Boot'])
        self.assertIn('created_at', data)
        target = data['targets'][0]
        self.assertEqual(target['name'], '운영 API')
        self.assertEqual(target['kind'], 'api')
        self.assertEqual(target['kind_label'], 'API')
        self.assertEqual(target['environment'], 'prod')
        self.assertEqual(target['environment_label'], '운영')
        self.assertEqual(target['config'], {'base_url': 'https://api.example.com', 'token_location': 'header'})
        self.assertEqual([verdict['environment'] for verdict in data['verdicts']], ['local', 'staging', 'prod'])
        prod = data['verdicts'][2]
        self.assertEqual((prod['status'], prod['status_label']), ('blocked', '불가'))
        self.assertEqual(prod['reasons'], ['점검하지 않은 칸 1개: 운영 API · 보안 헤더'])

    def test_대상은_먼저_등록한_것부터_돌려준다(self):
        Target.objects.create(project=self.project, name='먼저', kind='repo', environment='local')
        Target.objects.create(project=self.project, name='나중', kind='domain', environment='prod')

        response = self.get(self.project.pk)

        self.assertEqual([target['name'] for target in response.json()['targets']], ['먼저', '나중'])

    def test_다른_프로젝트의_대상은_넣지_않는다(self):
        other = Project.objects.create(name='karaoke')
        Target.objects.create(project=other, name='다른 대상', kind='repo', environment='local')

        response = self.get(self.project.pk)

        self.assertEqual(response.json()['targets'], [])

    def test_없는_프로젝트는_404다(self):
        response = self.get(self.project.pk + 1)

        self.assertEqual(response.status_code, 404)

    def test_로그인하지_않으면_403이고_데이터를_주지_않는다(self):
        self.client.logout()

        response = self.get(self.project.pk)

        self.assertEqual(response.status_code, 403)
        self.assertNotContains(response, 'investfeed', status_code=403)


class TargetCreateApiTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user('tester', password='correct-horse-battery')
        self.client.force_login(self.user)
        self.project = Project.objects.create(name='investfeed')
        self.url = reverse('api_target_create', args=[self.project.pk])

    def create(self, kind, config, client=None, url=None, **data):
        body = {'name': '대상', 'kind': kind, 'environment': 'prod', 'config': config, **data}
        return (client or self.client).post(url or self.url, body, content_type='application/json')

    def test_저장소를_등록하면_201이고_대상을_돌려준다(self):
        response = self.create('repo', {'path': '/Users/me/investfeed'})

        self.assertEqual(response.status_code, 201)
        target = Target.objects.get()
        self.assertEqual(target.project, self.project)
        self.assertEqual(target.kind, 'repo')
        self.assertEqual(target.environment, 'prod')
        self.assertEqual(target.config, {'path': '/Users/me/investfeed'})
        data = response.json()
        self.assertEqual(data['id'], target.pk)
        self.assertEqual(data['kind_label'], '저장소')
        self.assertEqual(data['environment_label'], '운영')
        self.assertEqual(data['config'], {'path': '/Users/me/investfeed'})

    def test_API는_비운_선택_칸을_config에_넣지_않는다(self):
        self.create('api', {
            'base_url': 'https://api.example.com',
            'swagger_url': '',
            'login_path': '',
            'token_location': 'header',
        })

        self.assertEqual(
            Target.objects.get().config,
            {'base_url': 'https://api.example.com', 'token_location': 'header'},
        )

    def test_API의_모든_칸을_저장한다(self):
        config = {
            'base_url': 'http://localhost:8081',
            'swagger_url': 'http://localhost:8081/v3/api-docs',
            'login_path': '/api/auth/login',
            'token_location': 'cookie',
        }

        self.create('api', config)

        self.assertEqual(Target.objects.get().config, config)

    def test_종류에_없는_칸은_저장하지_않는다(self):
        self.create('repo', {'path': '/Users/me/investfeed', 'password': 'secret'})

        self.assertEqual(Target.objects.get().config, {'path': '/Users/me/investfeed'})

    def test_localhost_주소도_등록된다(self):
        self.create('domain', {'url': 'http://localhost:8080'})

        self.assertEqual(Target.objects.get().config, {'url': 'http://localhost:8080'})

    def test_APK와_클라우드_계정을_등록한다(self):
        self.create('apk', {'path': '/Users/me/app.apk'}, name='앱')
        self.create('cloud', {'account_id': '123456789012', 'region': 'ap-northeast-2'}, name='AWS')

        self.assertEqual(Target.objects.get(name='앱').config, {'path': '/Users/me/app.apk'})
        self.assertEqual(
            Target.objects.get(name='AWS').config,
            {'account_id': '123456789012', 'region': 'ap-northeast-2'},
        )

    def test_잘못된_정보는_칸별_오류와_함께_400이다(self):
        cases = [
            ('repo', {'path': 'relative/path'}, 'path'),
            ('repo', {'path': '/Users/me/../secret'}, 'path'),
            ('repo', {}, 'path'),
            ('domain', {'url': 'ftp://example.com'}, 'url'),
            ('domain', {'url': 'example.com'}, 'url'),
            ('domain', {'url': 'https://user:pass@example.com'}, 'url'),
            ('api', {'base_url': 'https://a.com', 'token_location': 'header', 'login_path': 'login'}, 'login_path'),
            ('api', {'base_url': 'https://a.com', 'token_location': 'body'}, 'token_location'),
            ('apk', {'path': '/Users/me/app.zip'}, 'path'),
            ('cloud', {'account_id': '123', 'region': 'ap-northeast-2'}, 'account_id'),
            ('cloud', {'account_id': '123456789012', 'region': 'seoul'}, 'region'),
        ]
        for kind, config, field in cases:
            with self.subTest(kind=kind, config=config):
                response = self.create(kind, config)

                self.assertEqual(response.status_code, 400)
                self.assertIn(field, response.json()['config'])
                self.assertFalse(Target.objects.exists())

    def test_정보가_객체가_아니면_400이다(self):
        response = self.create('repo', ['/Users/me/investfeed'])

        self.assertEqual(response.status_code, 400)
        self.assertIn('config', response.json())
        self.assertFalse(Target.objects.exists())

    def test_종류와_환경은_정해진_값만_받는다(self):
        cases = [
            ('unknown', 'prod', 'kind'),
            ('repo', 'unknown', 'environment'),
        ]
        for kind, environment, field in cases:
            with self.subTest(kind=kind, environment=environment):
                response = self.create(kind, {'path': '/Users/me/a'}, environment=environment)

                self.assertEqual(response.status_code, 400)
                self.assertIn(field, response.json())
                self.assertFalse(Target.objects.exists())

    def test_이름이_비면_400이다(self):
        response = self.create('repo', {'path': '/Users/me/a'}, name='  ')

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()['name'], ['이름을 입력하세요.'])

    def test_같은_프로젝트에_같은_이름이면_400이고_정보_오류도_함께_준다(self):
        Target.objects.create(project=self.project, name='대상', kind='repo', environment='local')

        response = self.create('repo', {'path': 'relative'})

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()['name'], ['이 프로젝트에 같은 이름의 대상이 이미 있습니다.'])
        self.assertIn('path', response.json()['config'])
        self.assertEqual(Target.objects.count(), 1)

    def test_다른_프로젝트에는_같은_이름을_쓸_수_있다(self):
        other = Project.objects.create(name='karasearch')
        Target.objects.create(project=other, name='대상', kind='repo', environment='local')

        response = self.create('repo', {'path': '/Users/me/a'})

        self.assertEqual(response.status_code, 201)
        self.assertEqual(Target.objects.filter(project=self.project).count(), 1)

    def test_입력값으로_프로젝트를_바꿀_수_없다(self):
        other = Project.objects.create(name='karasearch')

        self.create('repo', {'path': '/Users/me/a'}, project=other.pk)

        self.assertEqual(Target.objects.get().project, self.project)

    def test_읽기_전용_칸은_보내도_무시된다(self):
        self.create('repo', {'path': '/Users/me/a'}, id=999, kind_label='가짜', created_at='2000-01-01T00:00:00Z')

        target = Target.objects.get()
        self.assertNotEqual(target.pk, 999)
        self.assertNotEqual(target.created_at.year, 2000)

    def test_없는_프로젝트는_404다(self):
        url = reverse('api_target_create', args=[self.project.pk + 1])

        response = self.create('repo', {'path': '/Users/me/a'}, url=url)

        self.assertEqual(response.status_code, 404)
        self.assertFalse(Target.objects.exists())

    def test_로그인하지_않으면_403이고_저장되지_않는다(self):
        self.client.logout()

        response = self.create('repo', {'path': '/Users/me/a'})

        self.assertEqual(response.status_code, 403)
        self.assertFalse(Target.objects.exists())

    def test_CSRF_토큰_없이_보내면_403이고_저장되지_않는다(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.user)

        response = self.create('repo', {'path': '/Users/me/a'}, client=client)

        self.assertEqual(response.status_code, 403)
        self.assertFalse(Target.objects.exists())


class CryptoTests(TestCase):
    def tearDown(self):
        # 키를 바꾼 테스트가 다른 테스트에 영향을 주지 않게, 만들어 둔 암호화 객체를 버린다.
        crypto._fernet.cache_clear()

    def test_암호화한_값은_원래_값과_다르고_되돌릴_수_있다(self):
        token = crypto.encrypt('p@ss word')

        self.assertNotIn('p@ss word', token)
        self.assertEqual(crypto.decrypt(token), 'p@ss word')

    def test_다른_키로는_풀_수_없다(self):
        token = crypto.encrypt('secret')
        crypto._fernet.cache_clear()

        with override_settings(SELFSPAR_ENCRYPTION_KEY=Fernet.generate_key().decode()):
            with self.assertRaises(InvalidToken):
                crypto.decrypt(token)


class TestAccountApiTests(TestCase):
    def setUp(self):
        self.user = get_user_model().objects.create_user('tester', password='correct-horse-battery')
        self.client.force_login(self.user)
        self.project = Project.objects.create(name='investfeed')
        self.target = Target.objects.create(project=self.project, name='운영 API', kind='api', environment='prod')
        self.url = reverse('api_account_list', args=[self.target.pk])

    def create(self, client=None, url=None, **data):
        body = {'label': '사용자 A', 'username': 'test-a@example.com', 'password': 'pw-a-1234', **data}
        return (client or self.client).post(url or self.url, body, content_type='application/json')

    def make_account(self, target=None, label='사용자 A'):
        account = TestAccount(target=target or self.target, label=label, username=f'{label}@example.com')
        account.set_password('pw')
        account.save()
        return account

    def test_계정을_추가하면_201이고_비밀번호는_응답에_없다(self):
        response = self.create()

        self.assertEqual(response.status_code, 201)
        data = response.json()
        self.assertEqual(data['label'], '사용자 A')
        self.assertEqual(data['username'], 'test-a@example.com')
        self.assertIn('created_at', data)
        self.assertNotIn('password', data)
        self.assertNotIn('pw-a-1234', response.content.decode())

    def test_비밀번호는_암호화해서_저장한다(self):
        self.create()

        account = TestAccount.objects.get()
        self.assertNotIn('pw-a-1234', account.password_encrypted)
        self.assertEqual(account.get_password(), 'pw-a-1234')

    def test_비밀번호_앞뒤_공백을_지우지_않는다(self):
        self.create(password=' pw ')

        self.assertEqual(TestAccount.objects.get().get_password(), ' pw ')

    def test_목록은_먼저_등록한_계정부터_비밀번호_없이_돌려준다(self):
        self.make_account(label='사용자 A')
        self.make_account(label='사용자 B')

        response = self.client.get(self.url)

        self.assertEqual(response.status_code, 200)
        self.assertEqual([item['label'] for item in response.json()], ['사용자 A', '사용자 B'])
        self.assertNotIn('password', response.json()[0])
        self.assertNotIn('password_encrypted', response.json()[0])

    def test_다른_대상의_계정은_목록에_넣지_않는다(self):
        other = Target.objects.create(project=self.project, name='다른 API', kind='api', environment='prod')
        self.make_account(target=other)

        self.assertEqual(self.client.get(self.url).json(), [])

    def test_도메인에도_등록할_수_있다(self):
        domain = Target.objects.create(project=self.project, name='웹', kind='domain', environment='prod')

        response = self.create(url=reverse('api_account_list', args=[domain.pk]))

        self.assertEqual(response.status_code, 201)

    def test_로그인이_없는_종류에는_등록할_수_없다(self):
        for kind in ('repo', 'apk', 'cloud'):
            with self.subTest(kind=kind):
                target = Target.objects.create(project=self.project, name=kind, kind=kind, environment='local')

                response = self.create(url=reverse('api_account_list', args=[target.pk]))

                self.assertEqual(response.status_code, 400)
                self.assertIn('detail', response.json())
                self.assertFalse(TestAccount.objects.exists())

    def test_빈_칸은_400이다(self):
        for field in ('label', 'username', 'password'):
            with self.subTest(field=field):
                response = self.create(**{field: ''})

                self.assertEqual(response.status_code, 400)
                self.assertIn(field, response.json())
                self.assertFalse(TestAccount.objects.exists())

    def test_같은_대상에_같은_이름이면_400이다(self):
        self.make_account(label='사용자 A')

        response = self.create(label='사용자 A')

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()['label'], ['이 대상에 같은 이름의 계정이 이미 있습니다.'])
        self.assertEqual(TestAccount.objects.count(), 1)

    def test_다른_대상에는_같은_이름을_쓸_수_있다(self):
        other = Target.objects.create(project=self.project, name='다른 API', kind='api', environment='prod')
        self.make_account(target=other, label='사용자 A')

        self.assertEqual(self.create(label='사용자 A').status_code, 201)

    def test_입력값으로_대상을_바꿀_수_없다(self):
        other = Target.objects.create(project=self.project, name='다른 API', kind='api', environment='prod')

        self.create(target=other.pk)

        self.assertEqual(TestAccount.objects.get().target, self.target)

    def test_삭제하면_204이고_지워진다(self):
        account = self.make_account()

        response = self.client.delete(reverse('api_account_detail', args=[account.pk]))

        self.assertEqual(response.status_code, 204)
        self.assertFalse(TestAccount.objects.exists())

    def test_없는_대상과_없는_계정은_404다(self):
        missing_target = reverse('api_account_list', args=[self.target.pk + 100])
        missing_account = reverse('api_account_detail', args=[999])

        self.assertEqual(self.client.get(missing_target).status_code, 404)
        self.assertEqual(self.create(url=missing_target).status_code, 404)
        self.assertEqual(self.client.delete(missing_account).status_code, 404)

    def test_상세_API는_대상마다_계정_수를_돌려준다(self):
        self.make_account(label='사용자 A')
        self.make_account(label='사용자 B')
        Target.objects.create(project=self.project, name='저장소', kind='repo', environment='local')

        response = self.client.get(reverse('api_project_detail', args=[self.project.pk]))

        counts = [(target['name'], target['account_count']) for target in response.json()['targets']]
        self.assertEqual(counts, [('운영 API', 2), ('저장소', 0)])

    def test_로그인하지_않으면_403이다(self):
        account = self.make_account()
        self.client.logout()

        self.assertEqual(self.client.get(self.url).status_code, 403)
        self.assertEqual(self.create(label='사용자 B').status_code, 403)
        self.assertEqual(self.client.delete(reverse('api_account_detail', args=[account.pk])).status_code, 403)
        self.assertEqual(TestAccount.objects.count(), 1)

    def test_CSRF_토큰_없이는_추가하거나_지울_수_없다(self):
        account = self.make_account()
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.user)

        self.assertEqual(self.create(client=client, label='사용자 B').status_code, 403)
        self.assertEqual(client.delete(reverse('api_account_detail', args=[account.pk])).status_code, 403)
        self.assertEqual(TestAccount.objects.count(), 1)
