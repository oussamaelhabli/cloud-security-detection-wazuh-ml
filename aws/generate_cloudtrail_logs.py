#!/usr/bin/env python3
"""
Générateur de journaux AWS CloudTrail simulés (cas : attribution inhabituelle
de privilèges à un compte de service).

Sorties (dans --out) :
  logs/AWSLogs/<compte>/CloudTrail/<région>/AAAA/MM/JJ/*.json.gz   (format CloudTrail)
  labels.csv      eventID, eventTime, userName, eventName, label, scenario_id, scenario_type
  scenarios.csv   un enregistrement par scénario généré (documentation du jeu de données)

Exemples :
  python generate_cloudtrail_logs.py --account 123456789012
  python generate_cloudtrail_logs.py --account 123456789012 --upload \
         --bucket cscc-cloudtrail-logs-123456789012 --profile log-generator

Règle d'étiquetage : label = 1 pour TOUS les événements d'un scénario malveillant
(reconnaissance incluse), label = 0 pour l'activité de fond et pour les scénarios
légitimes (faux positifs potentiels). Les plages IP utilisées sont celles réservées
à la documentation (RFC 5737) : aucune adresse réelle n'est impliquée.
"""
import argparse
import csv
import gzip
import json
import os
import random
import re
import string
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone

# ----------------------------------------------------------------- constantes
ADMINS = ["alice-admin", "bob-admin"]
SVC = ["svc-cicd", "svc-backup", "svc-monitoring", "svc-compromised"]
CI_IP, MON_IP, BKP_IP, APP_IP = "198.51.100.10", "198.51.100.20", "198.51.100.30", "198.51.100.40"
SVC_IP = {"svc-cicd": CI_IP, "svc-monitoring": MON_IP, "svc-backup": BKP_IP, "svc-compromised": APP_IP}
OFFICE_PREFIX, VPN_IP = "203.0.113.", "203.0.113.100"
ATTACKER_IPS = ["192.0.2.%d" % i for i in (13, 57, 88, 141, 199, 230)]

UA_CLI = "aws-cli/2.15.0 Python/3.11.6 Linux/5.15.0 exe/x86_64.ubuntu.22 prompt/off command/%s"
UA_BOTO = "Boto3/1.34.44 md/Botocore#1.34.44 ua/2.0 os/linux#5.15.0 lang/python#3.11.6"
UA_TF = "APN/1.0 HashiCorp/1.0 Terraform/1.6.6 terraform-provider-aws/5.31.0"
UA_ATTACK = "Boto3/1.34.44 md/Botocore#1.34.44 ua/2.0 os/linux#6.5.0-kali3-amd64 lang/python#3.11.8"
UA_CONSOLE = "console.amazonaws.com"

IAM, STS, S3, EC2 = ("iam.amazonaws.com", "sts.amazonaws.com", "s3.amazonaws.com", "ec2.amazonaws.com")
LOW_POLICIES = ["ReadOnlyAccess", "AmazonS3ReadOnlyAccess", "AmazonEC2ReadOnlyAccess",
                "CloudWatchReadOnlyAccess", "ViewOnlyAccess", "SecurityAudit"]
DEPLOY_POLICIES = ["AmazonS3ReadOnlyAccess", "CloudWatchLogsFullAccess",
                   "AmazonSQSFullAccess", "AmazonDynamoDBReadOnlyAccess"]


def pol(name):
    return f"arn:aws:iam::aws:policy/{name}"


def kebab(name):
    return re.sub(r"(?<!^)(?=[A-Z])", "-", name).lower()


class Gen:
    def __init__(self, account, seed, region):
        self.region = region
        self.acct = account
        self.rng = random.Random(seed)
        self.rows = []                    # (record, scenario_id)
        self.scen = {"BG": ("background_normal", 0, "Activité de fond légitime")}
        self.n_scen = 0

    # ------------------------------------------------------------ utilitaires
    def uid(self):
        return str(uuid.UUID(int=self.rng.getrandbits(128), version=4))

    def rid(self, n=16):
        return "".join(self.rng.choice(string.ascii_uppercase + string.digits) for _ in range(n))

    def ident(self, name):
        import hashlib
        h = hashlib.sha256(name.encode()).hexdigest().upper()
        return {"type": "IAMUser", "principalId": "AIDA" + h[:17],
                "arn": f"arn:aws:iam::{self.acct}:user/{name}", "accountId": self.acct,
                "accessKeyId": "AKIA" + h[20:36], "userName": name}

    def new(self, kind, label, desc):
        self.n_scen += 1
        sid = f"SC-{self.n_scen:04d}"
        self.scen[sid] = (kind, label, desc)
        return sid

    def office_ip(self):
        return OFFICE_PREFIX + str(self.rng.randint(1, 14))

    def admin_ua(self, name, svc="iam"):
        return UA_CONSOLE if self.rng.random() < 0.5 else UA_CLI % f"{svc}.{kebab(name)}"

    def emit(self, ts, actor, name, source, ip, ua, params=None, resp=None,
             region=None, ro=False, sid="BG"):
        if region is None:
            region = "us-east-1" if source == IAM else self.region
        rec = {
            "eventVersion": "1.09", "userIdentity": self.ident(actor),
            "eventTime": ts.strftime("%Y-%m-%dT%H:%M:%SZ"), "eventSource": source,
            "eventName": name, "awsRegion": region, "sourceIPAddress": ip, "userAgent": ua,
            "requestParameters": params, "responseElements": resp,
            "requestID": self.uid(), "eventID": self.uid(), "readOnly": ro,
            "eventType": "AwsApiCall", "managementEvent": True,
            "recipientAccountId": self.acct, "eventCategory": "Management",
        }
        self.rows.append((rec, sid))

    def key_resp(self, ts, user):
        return {"accessKey": {"userName": user, "accessKeyId": "AKIA" + self.rid(16),
                              "status": "Active", "createDate": ts.strftime("%b %d, %Y %I:%M:%S %p")}}

    def assume(self, ts, actor, ip, ua, role, sid="BG", session=None):
        self.emit(ts, actor, "AssumeRole", STS, ip, ua,
                  {"roleArn": f"arn:aws:iam::{self.acct}:role/{role}",
                   "roleSessionName": session or f"session-{self.rid(6).lower()}",
                   "durationSeconds": 3600},
                  {"credentials": {"accessKeyId": "ASIA" + self.rid(16),
                                   "sessionToken": "HIDDEN_DUE_TO_SECURITY_REASONS"}}, sid=sid)

    def doc(self, wide=False):
        if wide:
            stmt = {"Effect": "Allow", "Action": "*", "Resource": "*"}
        else:
            stmt = {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                    "Resource": f"arn:aws:logs:{self.region}:{self.acct}:*"}
        return json.dumps({"Version": "2012-10-17", "Statement": [stmt]})

    def step(self, t, lo=5, hi=20):
        return t + timedelta(seconds=self.rng.randint(lo, hi))

    @staticmethod
    def weekday(day):
        while day.weekday() >= 5:
            day -= timedelta(days=1)
        return day

    def biz(self, day):
        day = self.weekday(day)
        return day + timedelta(hours=self.rng.randint(9, 16), minutes=self.rng.randint(0, 59),
                               seconds=self.rng.randint(0, 59))

    def night(self, day):
        return day + timedelta(hours=self.rng.choice([0, 1, 2, 3, 4, 5, 22, 23]),
                               minutes=self.rng.randint(0, 59), seconds=self.rng.randint(0, 59))

    # ------------------------------------------------------------ activité de fond
    def background(self, day):
        rng, wk = self.rng, day.weekday() < 5
        end = day + timedelta(days=1)

        # supervision : toutes les ~5 min, 24h/24
        t, i = day + timedelta(seconds=rng.randint(0, 299)), 0
        while t < end:
            if i % 3 == 0:
                self.emit(t, "svc-monitoring", "DescribeInstances", EC2, MON_IP, UA_BOTO,
                          {"instancesSet": {}, "filterSet": {}}, ro=True)
            elif i % 3 == 1:
                self.emit(t, "svc-monitoring", "GetAccountSummary", IAM, MON_IP, UA_BOTO, ro=True)
            else:
                self.emit(t, "svc-monitoring", "ListBuckets", S3, MON_IP, UA_BOTO, ro=True)
            t += timedelta(seconds=300 + rng.randint(-20, 20))
            i += 1

        # CI/CD : AssumeRole réguliers en heures ouvrées
        if wk:
            t, n = day + timedelta(hours=8, minutes=rng.randint(0, 10)), 0
            while t < day + timedelta(hours=18):
                self.assume(t, "svc-cicd", CI_IP, UA_TF, "deploy-role", session=f"gitlab-job-{n}")
                if rng.random() < 0.3:
                    self.emit(t + timedelta(seconds=3), "svc-cicd", "GetCallerIdentity", STS,
                              CI_IP, UA_TF, ro=True)
                t += timedelta(minutes=rng.randint(10, 25))
                n += 1

        # sauvegarde : tous les jours vers 01h00
        t = day + timedelta(hours=1, minutes=rng.randint(0, 10))
        for k in range(rng.randint(10, 25)):
            name = ["ListBuckets", "GetBucketLocation", "GetBucketVersioning"][k % 3]
            params = None if name == "ListBuckets" else {"bucketName": f"prod-data-{k % 3 + 1}"}
            self.emit(t, "svc-backup", name, S3, BKP_IP, UA_BOTO, params, ro=True)
            t = self.step(t, 10, 40)

        # compte futur « compromis » : activité banale d'une application, depuis son IP habituelle
        t = day + timedelta(hours=10, minutes=rng.randint(0, 30))
        self.emit(t, "svc-compromised", "GetCallerIdentity", STS, APP_IP, UA_BOTO, ro=True)
        self.emit(t + timedelta(seconds=4), "svc-compromised", "ListBuckets", S3, APP_IP, UA_BOTO, ro=True)

        # administrateurs : consultations + quelques écritures IAM bénignes en heures ouvrées
        if wk:
            for _ in range(rng.randint(4, 12)):
                t = day + timedelta(hours=rng.randint(8, 17), minutes=rng.randint(0, 59),
                                    seconds=rng.randint(0, 59))
                name = rng.choice(["ListUsers", "ListRoles", "GetAccountSummary"])
                self.emit(t, rng.choice(ADMINS), name, IAM, self.office_ip(), UA_CONSOLE, ro=True)
            for _ in range(rng.choice([0, 0, 1, 1, 2, 3])):
                t = day + timedelta(hours=rng.randint(9, 17), minutes=rng.randint(0, 59),
                                    seconds=rng.randint(0, 59))
                admin, target = rng.choice(ADMINS), rng.choice(SVC)
                if rng.random() < 0.75:
                    self.emit(t, admin, "AttachUserPolicy", IAM, self.office_ip(),
                              self.admin_ua("AttachUserPolicy"),
                              {"userName": target, "policyArn": pol(rng.choice(LOW_POLICIES))})
                else:
                    self.emit(t, admin, "AddUserToGroup", IAM, self.office_ip(),
                              self.admin_ua("AddUserToGroup"),
                              {"groupName": "readonly-group", "userName": target})

    # ------------------------------------------------------------ scénarios légitimes
    def fp_deploy(self, day):
        sid = self.new("fp_deploy", 0, "Déploiement Terraform légitime par svc-cicd : rafale "
                       "d'attachements/politiques sur des rôles applicatifs (nuit ou jour)")
        rng = self.rng
        if rng.random() < 0.5:
            t = day + timedelta(hours=2, minutes=rng.randint(0, 40))
        else:
            t = self.biz(day)
        for _ in range(rng.randint(8, 15)):
            role = f"app-role-{rng.randint(1, 6)}"
            if rng.random() < 0.25:
                self.emit(t, "svc-cicd", "PutRolePolicy", IAM, CI_IP, UA_TF,
                          {"roleName": role, "policyName": "inline-logs",
                           "policyDocument": self.doc()}, sid=sid)
            else:
                self.emit(t, "svc-cicd", "AttachRolePolicy", IAM, CI_IP, UA_TF,
                          {"roleName": role, "policyArn": pol(rng.choice(DEPLOY_POLICIES))}, sid=sid)
            t = self.step(t)
        if rng.random() < 0.5:
            self.emit(t, "svc-cicd", "CreatePolicyVersion", IAM, CI_IP, UA_TF,
                      {"policyArn": f"arn:aws:iam::{self.acct}:policy/app-policy",
                       "policyDocument": self.doc(), "setAsDefault": True}, sid=sid)

    def fp_maint(self, day):
        sid = self.new("fp_maintenance", 0, "Fenêtre de maintenance planifiée : un admin attache "
                       "des politiques à des comptes de service à 02h-03h depuis le VPN")
        rng = self.rng
        t = day + timedelta(hours=2, minutes=rng.randint(0, 50))
        admin = rng.choice(ADMINS)
        for _ in range(rng.randint(3, 6)):
            self.emit(t, admin, "AttachUserPolicy", IAM, VPN_IP, UA_CLI % "iam.attach-user-policy",
                      {"userName": rng.choice(["svc-backup", "svc-monitoring"]),
                       "policyArn": pol(rng.choice(LOW_POLICIES + ["AmazonS3FullAccess"]))}, sid=sid)
            t = self.step(t, 20, 90)

    def fp_keyrot(self, day):
        sid = self.new("fp_key_rotation", 0, "Rotation planifiée des clés d'accès : chaque compte "
                       "de service crée puis supprime une clé (CreateAccessKey en rafale)")
        t = day + timedelta(hours=3, minutes=self.rng.randint(0, 30))
        for user in ["svc-cicd", "svc-backup", "svc-monitoring"]:
            self.emit(t, user, "CreateAccessKey", IAM, SVC_IP[user], UA_BOTO, {"userName": user},
                      self.key_resp(t, user), sid=sid)
            t += timedelta(seconds=self.rng.randint(60, 180))
            self.emit(t, user, "DeleteAccessKey", IAM, SVC_IP[user], UA_BOTO,
                      {"userName": user, "accessKeyId": "AKIA" + self.rid(16)}, sid=sid)
            t = self.step(t, 30, 120)

    def fp_onboard(self, day):
        sid = self.new("fp_onboarding", 0, "Création légitime d'un nouveau compte de service par "
                       "un admin (CreateUser + AttachUserPolicy + CreateAccessKey), heures ouvrées")
        rng = self.rng
        t, admin, ip = self.biz(day), rng.choice(ADMINS), self.office_ip()
        new_user = f"svc-new-{rng.randint(100, 999)}"
        self.emit(t, admin, "CreateUser", IAM, ip, self.admin_ua("CreateUser"),
                  {"userName": new_user}, sid=sid)
        t = self.step(t, 10, 40)
        self.emit(t, admin, "AttachUserPolicy", IAM, ip, self.admin_ua("AttachUserPolicy"),
                  {"userName": new_user, "policyArn": pol(rng.choice(LOW_POLICIES))}, sid=sid)
        t = self.step(t, 10, 40)
        self.emit(t, admin, "CreateAccessKey", IAM, ip, self.admin_ua("CreateAccessKey"),
                  {"userName": new_user}, self.key_resp(t, new_user), sid=sid)

    def fp_breakglass(self, day):
        sid = self.new("fp_breakglass", 0, "Attribution approuvée d'AdministratorAccess à un rôle "
                       "break-glass par un admin, heures ouvrées, IP du bureau")
        t, admin, ip = self.biz(day), self.rng.choice(ADMINS), self.office_ip()
        self.emit(t, admin, "ListAttachedRolePolicies", IAM, ip, UA_CONSOLE,
                  {"roleName": "break-glass-role"}, ro=True, sid=sid)
        self.emit(self.step(t, 10, 40), admin, "AttachRolePolicy", IAM, ip, UA_CONSOLE,
                  {"roleName": "break-glass-role", "policyArn": pol("AdministratorAccess")}, sid=sid)

    # ------------------------------------------------------------ scénarios malveillants
    def s_escalate(self, day):
        sid = self.new("s_self_escalation", 1, "svc-compromised s'attribue AdministratorAccess "
                       "(nuit, IP inconnue, outil de type Kali)")
        rng, ip, t = self.rng, self.rng.choice(ATTACKER_IPS), self.night(day)
        self.emit(t, "svc-compromised", "GetCallerIdentity", STS, ip, UA_ATTACK, ro=True, sid=sid)
        t = self.step(t)
        self.emit(t, "svc-compromised", "ListAttachedUserPolicies", IAM, ip, UA_ATTACK,
                  {"userName": "svc-compromised"}, ro=True, sid=sid)
        t = self.step(t)
        self.emit(t, "svc-compromised", "ListUsers", IAM, ip, UA_ATTACK, ro=True, sid=sid)
        t = self.step(t)
        self.emit(t, "svc-compromised", "AttachUserPolicy", IAM, ip, UA_ATTACK,
                  {"userName": "svc-compromised", "policyArn": pol("AdministratorAccess")}, sid=sid)

    def s_backdoor(self, day):
        sid = self.new("s_backdoor_user", 1, "svc-compromised crée un utilisateur « support-* », "
                       "lui donne AdministratorAccess et une clé d'accès")
        ip, t = self.rng.choice(ATTACKER_IPS), self.night(day)
        user = f"support-{self.rng.choice(['helper', 'ops', 'sync', 'tmp'])}-{self.rng.randint(10, 99)}"
        self.emit(t, "svc-compromised", "CreateUser", IAM, ip, UA_ATTACK, {"userName": user}, sid=sid)
        t = self.step(t)
        self.emit(t, "svc-compromised", "AttachUserPolicy", IAM, ip, UA_ATTACK,
                  {"userName": user, "policyArn": pol("AdministratorAccess")}, sid=sid)
        t = self.step(t)
        self.emit(t, "svc-compromised", "CreateAccessKey", IAM, ip, UA_ATTACK,
                  {"userName": user}, self.key_resp(t, user), sid=sid)

    def s_trust(self, day):
        sid = self.new("s_trust_policy", 1, "svc-compromised modifie la politique de confiance de "
                       "deploy-role pour autoriser un compte externe, puis assume le rôle")
        ip, t = self.rng.choice(ATTACKER_IPS), self.night(day)
        trust = json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999999999999:root"},
            "Action": "sts:AssumeRole"}]})
        self.emit(t, "svc-compromised", "UpdateAssumeRolePolicy", IAM, ip, UA_ATTACK,
                  {"roleName": "deploy-role", "policyDocument": trust}, sid=sid)
        self.assume(self.step(t, 20, 90), "svc-compromised", ip, UA_ATTACK, "deploy-role", sid=sid)

    def s_keytheft(self, day):
        sid = self.new("s_key_theft", 1, "svc-compromised crée des clés d'accès pour d'autres "
                       "comptes (admin ou autre service) depuis une IP inconnue")
        rng, ip, t = self.rng, self.rng.choice(ATTACKER_IPS), self.night(day)
        self.emit(t, "svc-compromised", "ListUsers", IAM, ip, UA_ATTACK, ro=True, sid=sid)
        for victim in rng.sample(["alice-admin", "bob-admin", "svc-backup", "svc-cicd"], rng.randint(1, 3)):
            t = self.step(t)
            self.emit(t, "svc-compromised", "CreateAccessKey", IAM, ip, UA_ATTACK,
                      {"userName": victim}, self.key_resp(t, victim), sid=sid)

    def s_stealth_newip(self, day):
        sid = self.new("s_stealth_new_ip", 1, "svc-cicd (identifiants volés) s'ajoute une politique "
                       "inline « *:* » sans utiliser AdministratorAccess, depuis une IP inconnue")
        ip, t = self.rng.choice(ATTACKER_IPS), self.biz(day)
        self.emit(t, "svc-cicd", "PutUserPolicy", IAM, ip, UA_ATTACK,
                  {"userName": "svc-cicd", "policyName": "maintenance",
                   "policyDocument": self.doc(wide=True)}, sid=sid)

    def s_stealth_known(self, day):
        sid = self.new("s_stealth_known_ip", 1, "Cas difficile : depuis l'IP et l'outil habituels de "
                       "la CI, svc-cicd remplace app-policy par une politique « *:* »")
        t = self.biz(day)
        self.emit(t, "svc-cicd", "CreatePolicyVersion", IAM, CI_IP, UA_TF,
                  {"policyArn": f"arn:aws:iam::{self.acct}:policy/app-policy",
                   "policyDocument": self.doc(wide=True), "setAsDefault": True}, sid=sid)


# ----------------------------------------------------------------- planification
def schedule(gen, funcs, n, days):
    gen.rng.shuffle(funcs)
    for i in range(n):
        d = days[min(int((i + gen.rng.random()) / n * len(days)), len(days) - 1)]
        funcs[i % len(funcs)](d)


def write_outputs(gen, out):
    gen.rows.sort(key=lambda r: r[0]["eventTime"])
    groups = defaultdict(list)
    for rec, _ in gen.rows:
        ts = datetime.strptime(rec["eventTime"], "%Y-%m-%dT%H:%M:%SZ")
        bucket = ts.replace(minute=0, second=0) + timedelta(hours=1)   # 1 fichier / heure / région
        groups[(rec["awsRegion"], bucket)].append(rec)
    n_files = 0
    for (region, b), recs in groups.items():
        d = os.path.join(out, "logs", "AWSLogs", gen.acct, "CloudTrail", region,
                         b.strftime("%Y"), b.strftime("%m"), b.strftime("%d"))
        os.makedirs(d, exist_ok=True)
        name = f"{gen.acct}_CloudTrail_{region}_{b.strftime('%Y%m%dT%H%MZ')}_{gen.rid(8).lower()}.json.gz"
        with gzip.open(os.path.join(d, name), "wt", encoding="utf-8") as f:
            json.dump({"Records": recs}, f)
        n_files += 1

    with open(os.path.join(out, "labels.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["eventID", "eventTime", "userName", "eventName", "label", "scenario_id", "scenario_type"])
        for rec, sid in gen.rows:
            kind, label, _ = gen.scen[sid]
            w.writerow([rec["eventID"], rec["eventTime"], rec["userIdentity"]["userName"],
                        rec["eventName"], label, sid, kind])

    by = defaultdict(list)
    for rec, sid in gen.rows:
        by[sid].append(rec)
    with open(os.path.join(out, "scenarios.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["scenario_id", "scenario_type", "label", "actor", "start", "end", "n_events", "description"])
        for sid, (kind, label, desc) in sorted(gen.scen.items()):
            if sid == "BG":
                continue
            r = by[sid]
            w.writerow([sid, kind, label, r[0]["userIdentity"]["userName"],
                        r[0]["eventTime"], r[-1]["eventTime"], len(r), desc])
    return n_files


def upload(out, bucket, profile, region):
    import boto3
    session = boto3.Session(profile_name=profile, region_name=region) if profile \
        else boto3.Session(region_name=region)
    s3, root, n = session.client("s3"), os.path.join(out, "logs"), 0
    for dp, _, files in os.walk(root):
        for fn in files:
            path = os.path.join(dp, fn)
            s3.upload_file(path, bucket, os.path.relpath(path, root).replace(os.sep, "/"))
            n += 1
    print(f"{n} fichiers envoyés vers s3://{bucket}/")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--account", required=True, help="ID du compte AWS (12 chiffres)")
    p.add_argument("--days", type=int, default=30)
    p.add_argument("--end-date", help="AAAA-MM-JJ (exclu, UTC). Défaut : aujourd'hui")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--n-suspect", type=int, default=30, help="nombre de scénarios malveillants")
    p.add_argument("--n-fp", type=int, default=24, help="nombre de scénarios légitimes « piégeux »")
    p.add_argument("--out", default="out")
    p.add_argument("--upload", action="store_true")
    p.add_argument("--bucket")
    p.add_argument("--profile")
    p.add_argument("--region", default="eu-north-1", help="région de ton bucket/trail (événements non-IAM)")
    a = p.parse_args()

    end = (datetime.strptime(a.end_date, "%Y-%m-%d") if a.end_date
           else datetime.now(timezone.utc).replace(tzinfo=None)).replace(hour=0, minute=0, second=0, microsecond=0)
    days = [end - timedelta(days=a.days - i) for i in range(a.days)]

    g = Gen(a.account, a.seed, a.region)
    for d in days:
        g.background(d)
    schedule(g, [g.fp_deploy, g.fp_maint, g.fp_keyrot, g.fp_onboard, g.fp_breakglass], a.n_fp, days)
    schedule(g, [g.s_escalate, g.s_backdoor, g.s_trust, g.s_keytheft,
                 g.s_stealth_newip, g.s_stealth_known], a.n_suspect, days)

    n_files = write_outputs(g, a.out)
    n_susp = sum(1 for _, s in g.rows if g.scen[s][1] == 1)
    print(f"Période : {days[0]:%Y-%m-%d} -> {days[-1]:%Y-%m-%d} (UTC)")
    print(f"{len(g.rows)} événements, dont {n_susp} suspects ({100 * n_susp / len(g.rows):.2f} %)")
    print(f"{g.n_scen} scénarios, {n_files} fichiers .json.gz dans {a.out}/logs")
    if a.upload:
        if not a.bucket:
            p.error("--upload nécessite --bucket")
        upload(a.out, a.bucket, a.profile, a.region)


if __name__ == "__main__":
    main()
