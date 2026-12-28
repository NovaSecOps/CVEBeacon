"""One Jira v2 issue per project and CVE, using the channel owner's account."""

from __future__ import annotations

import base64
import hashlib
import re
from urllib.parse import urlencode

from ..http import HttpClient
from .channels import ChannelConfig
from .delivery import AUTH_MAX_ATTEMPTS, DeliveryFailure, _http_call, _json_body, _secret

_REQUIRED = {"summary", "description", "labels"}
_SUPPLIED = _REQUIRED | {"project", "issuetype"}
_FIELD_IDS = _SUPPLIED | {
    "assignee", "components", "duedate", "environment", "fixVersions", "priority",
    "reporter", "security", "timetracking", "versions", "parent", "resolution", "attachment",
}
MAX_PAUSE_SECONDS = 86400
# Lists of allowed values and long comments need far more than a normal reply.
_LIST_LIMIT = 8 * 1024 * 1024
_BAD_REPLY = "Jira returned an incomplete answer. Check the site and sign-in."


def destination(channel: ChannelConfig) -> str:
    options = channel.options
    return hashlib.sha256(f"{options['site']}\n{options['project']}".encode()).hexdigest()


def retry_key(channel: ChannelConfig) -> str:
    return "jira_retry_" + hashlib.sha256(channel.options["site"].encode()).hexdigest()


def _valid_key(project, key):
    return isinstance(key, str) and re.fullmatch(rf"{project}-[1-9][0-9]{{0,18}}", key)


def _check_key(project, key, *, ambiguous=False):
    if _valid_key(project, key):
        return key
    if isinstance(key, str) and re.fullmatch(r"[A-Z][A-Z0-9_]*-[1-9][0-9]{0,18}", key):
        raise DeliveryFailure("Jira uses another project key now. Change the project key of this channel.",
                              ambiguous=ambiguous)
    raise DeliveryFailure(_BAD_REPLY, ambiguous=ambiguous)


def ticket_links(channels, event, *, state=None, channel=None):
    """Only build links from the matching current destination, never a reply URL."""
    links = {}
    saved = event.details.get("jira")
    if not isinstance(saved, dict) or state and state != "sent":
        return links
    for item in channels:
        if item.type != "jira" or channel and item.name != channel:
            continue
        ticket = saved.get(item.name)
        if isinstance(ticket, list) and len(ticket) == 2 and ticket[0] == destination(item):
            key = ticket[1]
            if _valid_key(item.options["project"], key):
                site = item.options.get("link_site") or item.options["site"]
                links[item.name] = (key, f"{site}/browse/{key}")
    return links


def _fields(names):
    # Jira may echo arbitrary input, even in keys. Only display known field IDs.
    safe = [name for name in names if isinstance(name, str)
            and (name in _FIELD_IDS or re.fullmatch(r"customfield_[0-9]{1,20}", name))]
    return " Check these fields: " + ", ".join(sorted(safe)[:6]) + "." if safe else ""


class Jira:
    def __init__(self, channel, http, deadline, monotonic):
        self.channel = channel
        self.http = http
        self.deadline = deadline
        self.monotonic = monotonic
        options = channel.options
        self.base = options["site"] + "/rest/api/2/"
        self.project = options["project"]
        self.issue_type = options["issue_type"]
        self.cloud = options["auth"] == "cloud"
        token = _secret(channel, "token")
        if options["auth"] == "bearer":
            self.auth = "Bearer " + token
        else:
            text = f"{options['username']}:{token}"
            self.auth = "Basic " + base64.b64encode(text.encode()).decode("ascii")

    def request(self, path, *, body=None, fallback=False, limit=65536, **params):
        remaining = self.deadline - self.monotonic()
        if remaining <= 0:
            raise DeliveryFailure("Jira check ran out of time.")
        writing = body is not None
        url = self.base + path + ("?" + urlencode(params) if params else "")
        try:
            result = _http_call(
                self.http, "POST" if writing else "GET", url,
                headers={"Authorization": self.auth, "Accept": "application/json"},
                json_body=body, timeout=min(remaining, self.channel.timeout_seconds),
                body_limit=limit,
            )
        except DeliveryFailure as exc:
            raise DeliveryFailure(exc.category, ambiguous=writing and exc.ambiguous) from None
        status = result.status_code
        data = _json_body(result) if len(result.body) < limit else None
        if status == (201 if writing else 200) and isinstance(data, dict):
            return data
        if fallback and status == 404:
            return None
        if status in (401, 403):
            hint = ("Check the sign-in name and token or password." if status == 401
                    else "Check the account's project permissions and token access.")
            raise DeliveryFailure(f"Jira HTTP {status}. {hint}", attempts_limit=AUTH_MAX_ATTEMPTS)
        if status == 404:
            raise DeliveryFailure("Jira HTTP 404. Check the site path and project key.")
        if status in (400, 422):
            errors = data.get("errors") if isinstance(data, dict) else None
            hint = _fields(errors) if isinstance(errors, dict) else ""
            raise DeliveryFailure(f"Jira HTTP {status}. Check the project and required fields." + hint)
        if status == 429:
            wait = HttpClient._retry_after(result.headers.get("retry-after"), 300, MAX_PAUSE_SECONDS)
            raise DeliveryFailure("Jira HTTP 429. Wait before trying again.", retry_after=wait)
        if 300 <= status < 400:
            raise DeliveryFailure("Jira redirected the request. Use the final HTTPS site address.")
        hint = _BAD_REPLY if status < 300 else f"Jira HTTP {status}. Check the service."
        raise DeliveryFailure(hint, ambiguous=writing and (status < 300 or status >= 500 or status == 408))

    def search(self, label):
        result = self.request(
            "search/jql" if self.cloud else "search", fields="key", maxResults=1,
            jql=f'project = "{self.project}" AND labels = "{label}"',
        )
        issues = result.get("issues")
        if issues == [] and result.get("isLast", True) is True and not any(
            result.get(key) for key in ("nextPageToken", "total", "warnings", "warningMessages", "errorMessages", "errors")
        ):
            return None
        if isinstance(issues, list) and issues and isinstance(issues[0], dict):
            return _check_key(self.project, issues[0].get("key"))
        raise DeliveryFailure(_BAD_REPLY)

    def send(self, store, events, message):
        cve = events[0].cve_id
        if not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,19}", cve):
            raise DeliveryFailure("Invalid CVE ID for Jira.")
        label = "cvebeacon-" + cve.lower()
        target = destination(self.channel)
        key = self.search(label) or store.jira_key(cve, target)
        if key is None:
            response = self.request("issue", body={"fields": {
                "project": {"key": self.project}, "issuetype": {"name": self.issue_type},
                "summary": message.subject, "description": message.body,
                "labels": [label, *self.channel.options["labels"]],
            }})
            key = _check_key(self.project, response.get("key"), ambiguous=True)
        elif not _valid_key(self.project, key):
            raise DeliveryFailure(_BAD_REPLY)
        elif self.channel.options["comment_updates"] and any(
            not event.initial and event.kind != "match" for event in events
        ):
            self._comment(key, events, message.body)
        return target, key

    def _comment(self, key, events, body):
        # The same delivery can come back after a lost reply or a restore.
        path = f"issue/{key}/comment"
        ids = sorted((e.event_id, e.kind, e.rule, e.created_at) for e in events)
        reference = "CVEBeacon update " + hashlib.sha256(repr(ids).encode()).hexdigest()[:20]
        # The saved key still works after a move or without the label.
        comments = self._pages(path, "comments", fallback=True)
        if comments is None:
            raise DeliveryFailure(f"Ticket {key} was deleted or this account cannot see it.", one_ticket=True)
        for comment in comments:
            if not isinstance(comment.get("body"), str):
                raise DeliveryFailure(_BAD_REPLY)
            if reference in comment["body"]:
                return
        result = self.request(path, body={"body": f"{body}\n\n{reference}"})
        if not re.fullmatch(r"[0-9]{1,20}", str(result.get("id"))):
            raise DeliveryFailure(_BAD_REPLY, ambiguous=True)

    def _pages(self, path, field, *, fallback=False):
        items = []
        for _ in range(50):
            data = self.request(path, startAt=len(items), maxResults=20,
                                fallback=fallback and not items, limit=_LIST_LIMIT)
            if data is None:
                return None
            page = data.get(field, data.get("values"))
            if not isinstance(page, list) or not all(isinstance(item, dict) for item in page):
                raise DeliveryFailure(_BAD_REPLY)
            if data.get("startAt", len(items)) != len(items):
                raise DeliveryFailure(_BAD_REPLY)
            items.extend(page)
            total = data.get("total")
            last = data.get("isLast", data.get("last"))
            if last is True or (total == len(items) and last is not False):
                return items
            if not page:
                break
        raise DeliveryFailure(_BAD_REPLY)

    def _type(self, types):
        for item in types:
            if item.get("name") == self.issue_type and not item.get("subtask"):
                return item
        raise DeliveryFailure("Choose an issue type this account can create in the project.")

    def check(self):
        """Read permissions and the create screen without sending a test issue."""
        identity = self.request("myself")
        if not (identity.get("accountId") or identity.get("name") or identity.get("key")):
            raise DeliveryFailure("Check the Jira sign-in name and token.")
        names = ("BROWSE_PROJECTS", "CREATE_ISSUES")
        if self.channel.options["comment_updates"]:
            names += ("ADD_COMMENTS",)
        permissions = self.request("mypermissions", projectKey=self.project,
                                   permissions=",".join(names), limit=_LIST_LIMIT).get("permissions", {})
        if not all(permissions.get(name, {}).get("havePermission") is True for name in names):
            rights = "Browse Projects and Create Issues"
            if self.channel.options["comment_updates"]:
                rights += " and Add Comments"
            raise DeliveryFailure(f"Check the {rights} permissions.")
        path = f"issue/createmeta/{self.project}/issuetypes"
        types = self._pages(path, "issueTypes", fallback=not self.cloud)
        if types is None:  # Server before 8.4 only has the combined endpoint.
            data = self.request("issue/createmeta", projectKeys=self.project,
                                issuetypeNames=self.issue_type, expand="projects.issuetypes.fields", limit=_LIST_LIMIT)
            project = next((p for p in data.get("projects", []) if p.get("key") == self.project), {})
            fields = self._type(project.get("issuetypes", [])).get("fields", {})
        else:
            identifier = self._type(types).get("id")
            if not re.fullmatch(r"[0-9]{1,20}", str(identifier)):
                raise DeliveryFailure(_BAD_REPLY)
            values = self._pages(f"{path}/{identifier}", "fields")
            fields = {item.get("fieldId") or item.get("key"): item for item in values}
        missing = {name for name in _REQUIRED
                   if name not in fields or "set" not in fields[name].get("operations", ["set"])}
        if missing:
            raise DeliveryFailure("Add the missing fields to the Jira create screen." + _fields(missing))
        required = [key for key, field in fields.items() if key not in _SUPPLIED
                    and field.get("required") and not field.get("hasDefaultValue")]
        if required:
            raise DeliveryFailure("Set defaults for required Jira fields." + _fields(required))
        self.search("cvebeacon-cve-2000-0001")
