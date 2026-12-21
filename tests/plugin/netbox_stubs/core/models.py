from django.db import models


class Job(models.Model):
    name = models.CharField(max_length=200)
    status = models.CharField(max_length=30, default="pending")
