# 칸마다 확인하지 못한 규칙과 원인을 남겨, 화면에 '일부 확인 못 함'을 보여 주고 판정에 넣는다.

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('scans', '0005_heartbeat'),
    ]

    operations = [
        migrations.AddField(
            model_name='modulerun',
            name='unchecked',
            field=models.JSONField(blank=True, default=list, verbose_name='확인하지 못한 규칙'),
        ),
    ]
