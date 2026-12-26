# 매일 자동 의존성 점검: 점검을 누가 시작했는지와, 다시 해 볼 만한 실패인지를 남긴다.
# 이미 있는 점검은 모두 직접 실행한 것이고, 이미 끝난 칸은 다시 해 볼 대상이 아니라서 기본값으로 채운다.

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('scans', '0006_modulerun_unchecked'),
    ]

    operations = [
        migrations.AddField(
            model_name='scan',
            name='trigger',
            field=models.CharField(
                choices=[('manual', '직접 실행'), ('auto', '자동 실행')],
                default='manual',
                max_length=10,
                verbose_name='실행 방식',
            ),
        ),
        migrations.AddField(
            model_name='modulerun',
            name='retryable',
            field=models.BooleanField(default=False, verbose_name='다시 해 볼 만한 실패'),
        ),
    ]
