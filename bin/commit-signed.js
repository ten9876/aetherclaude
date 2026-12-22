#!/usr/bin/env node
// Create a SIGNED commit on a remote branch via GitHub's Git Data API.
// Commits made via the API on behalf of a GitHub App are automatically signed
// with GitHub's key, so the resulting commit shows as Verified. That holds only
// while the request names no author or committer.
//
// Replaces the local `git push` step in the orchestrator. Reads the file
// changes from the worktree (compared to main), uploads each file on its own,
// makes one signed commit of them and then points the remote branch at it.
// GitHub ends a request after 10 seconds, which one request with every file in
// it exceeds once tests/tests.cmake is among them.
//
// Usage:
//   commit-signed.js <branch> <commit-message> <worktree-path>
//
// Outputs JSON: {sha: "...", verified: true} on success, {error: "..."} on failure.

const crypto = require('crypto');
const https = require('https');
const fs = require('fs');
const path = require('path');
const { execFileSync, execSync } = require('child_process');

const HOME = require('os').homedir();
const UPSTREAM_REPO = 'aethersdr/AetherSDR';
const [REPO_OWNER, REPO_NAME] = UPSTREAM_REPO.split('/');

function loadEnv() {
    const env = {};
    try {
        fs.readFileSync(path.join(HOME, '.env'), 'utf8').split('\n').forEach(l => {
            if (l && !l.startsWith('#') && l.includes('=')) {
                const [k, ...v] = l.split('=');
                env[k.trim()] = v.join('=').trim();
            }
        });
    } catch (e) {}
    return env;
}

function makeJWT(env) {
    const pk = fs.readFileSync(path.join(HOME, '.github-app-key.pem'), 'utf8');
    const now = Math.floor(Date.now() / 1000);
    const h = Buffer.from('{"alg":"RS256","typ":"JWT"}').toString('base64url');
    const p = Buffer.from(JSON.stringify({iat: now - 60, exp: now + 600, iss: env.GITHUB_APP_ID})).toString('base64url');
    const s = crypto.createSign('RSA-SHA256');
    s.update(`${h}.${p}`);
    return `${h}.${p}.${s.sign(pk, 'base64url')}`;
}

function apiCall(method, apiPath, body, token, bearer) {
    return new Promise((resolve, reject) => {
        const data = body ? JSON.stringify(body) : null;
        const opts = {
            hostname: 'api.github.com',
            path: apiPath,
            method: method,
            headers: {
                'Authorization': `${bearer ? 'Bearer' : 'token'} ${token}`,
                'Accept': 'application/vnd.github+json',
                'User-Agent': 'AetherClaude-Commit/1.0',
                'Content-Type': 'application/json'
            }
        };
        if (data) opts.headers['Content-Length'] = Buffer.byteLength(data);
        const req = https.request(opts, res => {
            let body = '';
            res.on('data', c => body += c);
            res.on('end', () => {
                if (res.statusCode >= 400) {
                    const e = new Error(`${method} ${apiPath}: HTTP ${res.statusCode}: ${body.substring(0, 500)}`);
                    e.status = res.statusCode;
                    return reject(e);
                }
                try {
                    resolve(JSON.parse(body));
                } catch (e) {
                    reject(new Error(`${method} ${apiPath}: HTTP ${res.statusCode} with a reply that is not JSON: ${body.substring(0, 200)}`));
                }
            });
        });
        req.on('error', reject);
        if (data) req.write(data);
        req.end();
    });
}

// Uploads and commits change nothing a reader sees until the branch moves, so
// they can be sent again after a server error or a lost connection.
async function retried(...args) {
    for (const wait of [2000, 5000, null]) {
        try {
            return await apiCall(...args);
        } catch (e) {
            if (wait === null || (e.status && e.status < 500)) throw e;
            await new Promise(done => setTimeout(done, wait));
        }
    }
}

function git(args, cwd) {
    return execSync(`git ${args}`, { cwd, encoding: 'utf8' }).trim();
}

async function main() {
    const branch = process.argv[2];
    const message = process.argv[3];
    const worktree = process.argv[4];
    if (!branch || !message || !worktree) {
        console.log(JSON.stringify({error: 'Usage: commit-signed.js <branch> <message> <worktree-path>'}));
        process.exit(1);
    }

    // 1. Get installation token (using App aethersdr org install)
    const env = loadEnv();
    const jwt = makeJWT(env);
    const inst = await apiCall('GET', `/repos/${UPSTREAM_REPO}/installation`, null, jwt, true);
    const perms = {repositories: [UPSTREAM_REPO.split('/')[1]], permissions: {contents: 'write', pull_requests: 'write', metadata: 'read'}};
    const tokResp = await apiCall('POST', `/app/installations/${inst.id}/access_tokens`, perms, jwt, true);
    const token = tokResp.token;

    // 2. Compute file changes vs origin/main
    git('fetch origin main --quiet', worktree);

    // Rebase the local branch onto the just-fetched origin/main BEFORE
    // diffing. Without this, the diff treats upstream additions that
    // landed while Claude was working as deletions in the new commit —
    // silently reverting the upstream PR. Issue #34 (incidents on
    // AetherSDR #2714 and #2725) was exactly this: Claude's worktree
    // was based on origin/main at time T, upstream merged a PR moving
    // origin/main to T+1, and the diff against T+1 included T+1's
    // additions as deletions because they were "missing" from the
    // worktree. Rebasing first applies Claude's commits on top of
    // current origin/main so the resulting diff contains only Claude's
    // intended changes.
    try {
        git('-c user.name="aethersdr-agent[bot]" '
            + '-c user.email="aethersdr-agent@users.noreply.github.com" '
            + 'rebase origin/main', worktree);
    } catch (e) {
        try { git('rebase --abort', worktree); } catch (e2) {}
        console.log(JSON.stringify({error:
            'Failed to rebase onto origin/main (likely conflicts with '
            + 'upstream changes that landed while Claude was working): '
            + (e.message || String(e)).substring(0, 300)}));
        process.exit(1);
    }

    const baseSha = git('rev-parse origin/main', worktree);
    const status = git('diff --name-status origin/main', worktree);

    const additions = [];
    const deletions = [];
    for (const line of status.split('\n').filter(Boolean)) {
        // git diff --name-status format: "M\tpath", "A\tpath", "D\tpath", "R100\told\tnew"
        const parts = line.split('\t');
        const code = parts[0][0];  // first char: M/A/D/R
        if (code === 'D') {
            deletions.push({path: parts[1]});
        } else if (code === 'R') {
            // rename: delete old, add new
            deletions.push({path: parts[1]});
            const newPath = parts[2];
            additions.push({path: newPath, contents: fs.readFileSync(path.join(worktree, newPath)).toString('base64')});
        } else {
            // A or M (or copy C)
            const filePath = parts[parts.length - 1];
            additions.push({path: filePath, contents: fs.readFileSync(path.join(worktree, filePath)).toString('base64')});
        }
    }

    if (additions.length === 0 && deletions.length === 0) {
        console.log(JSON.stringify({error: 'No changes to commit'}));
        process.exit(1);
    }

    // 3. The commit goes on top of the branch if it exists, else of main. A
    //    branch that main already contains has nothing of its own to keep.
    const api = `/repos/${UPSTREAM_REPO}/git`;
    let head = null;
    try {
        head = (await retried('GET', `${api}/ref/heads/${branch}`, null, token, false)).object.sha;
    } catch (e) {
        if (e.status !== 404) throw e;
    }
    let parent = baseSha;
    if (head) {
        try { git(`merge-base --is-ancestor ${head} ${baseSha}`, worktree); } catch (e) { parent = head; }
    }

    // 4. Upload the files, then make the tree and the commit.
    const tree = deletions.map(d => ({path: d.path, mode: '100644', type: 'blob', sha: null}));
    for (const {path: file, contents} of additions) {
        const blob = await retried('POST', `${api}/blobs`, {content: contents, encoding: 'base64'}, token, false);
        // No shell here: the agent chose the file's name.
        const entry = execFileSync('git', ['ls-files', '-s', '--', file], {cwd: worktree, encoding: 'utf8'});
        const mode = entry.startsWith('100755') ? '100755' : '100644';
        tree.push({path: file, mode, type: 'blob', sha: blob.sha});
    }
    const parentTree = (await retried('GET', `${api}/commits/${parent}`, null, token, false)).tree.sha;
    const newTree = await retried('POST', `${api}/trees`, {base_tree: parentTree, tree}, token, false);
    const commit = await retried('POST', `${api}/commits`,
        {message: message.trim(), tree: newTree.sha, parents: [parent]}, token, false);

    // 5. Point the branch at it.
    if (head) {
        await retried('PATCH', `${api}/refs/heads/${branch}`, {sha: commit.sha, force: false}, token, false);
    } else {
        await apiCall('POST', `${api}/refs`, {ref: `refs/heads/${branch}`, sha: commit.sha}, token, false);
    }
    const verified = commit.verification ? commit.verification.verified : null;
    console.log(JSON.stringify({sha: commit.sha, url: commit.html_url, verified, signedByGitHub: verified}));
}

main().catch(e => {
    console.log(JSON.stringify({error: e.message}));
    process.exit(1);
});
