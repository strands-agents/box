"""Interpret published GitHub review signals for the current pull request revision."""

import re


def automated(author):
    return author.get('login') == 'strandly-the-agent' or (
        author.get('__typename') == 'Bot' and author.get('login') in ('github-actions', 'github-actions[bot]'))

VERDICT = re.compile(r'^assessment\s*:\s*(.+)', re.I)
HEAD_LABEL = r'(?:re-review (?:at|of)|reviewed (?:at|head)|review at|head sha:|no new findings at)'
SHA = r'`?([0-9a-f]{7,40})`?'
CITED_HEAD = re.compile(rf'\b{HEAD_LABEL}\s*{SHA}\b', re.I)
# Preserve recognized pre-format approvals. New headings use the reviewer prompt's
# fixed format. An unfamiliar qualification asks for a fresh review.
SIGNOFF = re.compile(
    rf"approved?(?: from the review side|, with (?:one |a )?non-blocking inline suggestion"
    rf"|\s*\((?:(?:from the review side; )?{HEAD_LABEL}\s*{SHA}"
    rf"(?:, the changes since {SHA}|, after the `origin/main` merge)?"
    r"|comment only[,;] nothing blocks the merge|(?:as a comment; )?no (?:blocking|remaining) findings"
    r"|one non-blocking suggestion inline"
    r"|the bot can only comment, so this counts as an approval recommendation"
    r"|from my side; a maintainer still has to approve"
    r"|from the review side; the decision entry still needs a maintainer's sign-off, as the description says"
    r"|pending (?:the|one) maintainer question below|pending (?:the )?maintainer interface approval(?: noted earlier)?)\))?"
    r"(?:, pending (?:the maintainer approval|a maintainer's sign-off(?: on [\w -]+)?))?", re.I)
BLOCKING = re.compile(r'^(?:\[blocking\]|blocking\s*:|blocker\s*:|(?:critical|important|suggestion)\s+\(blocking\):)', re.I)


def human(author):
    return (author or {}).get('__typename') == 'User' and not automated(author)


def strandly_evidence(events, head, action_head=lambda event: None):
    for event in reversed(events):
        if not automated(event.get('author') or {}):
            continue
        first = (event.get('body') or '').strip().split('\n', 1)[0].replace('**', '')
        verdict = VERDICT.match(first)
        state = event.get('state')
        commit = (event.get('commit') or {}).get('oid')
        if not verdict and state not in ('APPROVED', 'CHANGES_REQUESTED', 'DISMISSED'):
            continue
        if state == 'DISMISSED':
            return 'Waiting for Strandly', None
        heading = verdict[1].strip() if verdict else ''
        clause = re.split(r'[.!](?:\s|$)', heading, maxsplit=1)[0]
        if state == 'CHANGES_REQUESTED':
            return 'Waiting for Strandly clearance', None
        if verdict and not SIGNOFF.fullmatch(clause):
            if re.match(r'^approved?\b', heading, re.I):
                return 'Unclear Strandly verdict. Rerun /strands review', None
            return 'Waiting for Strandly clearance', None
        if event.get('lastEditedAt'):
            return 'Strandly assessment needs verification', None
        if event['author']['login'] != 'strandly-the-agent':
            reviewed = action_head(event)
            if not reviewed:
                return 'Strandly assessment needs verification', None
            if reviewed != head:
                return 'Waiting for Strandly on this commit', None
        cited = CITED_HEAD.search(heading)
        if (commit and commit != head) or (cited and not head.startswith(cited[1].lower())):
            return 'Waiting for Strandly on this commit', None
        if event['author']['login'] == 'strandly-the-agent' and not commit and not cited:
            return 'Waiting for Strandly on this commit', None
        return '', event.get('submittedAt') or event.get('createdAt')
    return 'Waiting for Strandly', None


def review_evidence(history, action_head=lambda event: None):
    for opinion in history.get('opinions', {}).get('nodes', []):
        if opinion['state'] == 'CHANGES_REQUESTED' and human(opinion.get('author')):
            return 'Human requested changes', None
    for thread in history['reviewThreads']['nodes']:
        if thread['isResolved']:
            continue
        for comment in thread['comments']['nodes']:
            if human(comment.get('author')) and BLOCKING.match(comment['body'].lstrip().replace('**', '')):
                return 'Human marked a discussion blocking', None
        if thread['comments']['pageInfo']['hasNextPage']:
            return 'Review discussion needs verification', None
    if history['reviewThreads']['pageInfo']['hasNextPage']:
        return 'Review discussions need verification', None
    return strandly_evidence(history['assessments']['nodes'], history['headRefOid'], action_head)
