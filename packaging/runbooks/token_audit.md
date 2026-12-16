# Audit API tokens and what they can do

plane: pve

Reads only: never add, change or remove a token or a permission. Lists: read plain first, and an empty list ends there (fields= on an empty list is refused). An answer that fails or is refused is unread: say so, never "no tokens".

1. GET /access/users with full=1. root@pam is always there: a list without it hides users this token may not see (it needs Sys.Audit on the access tree), so every token is unread. For each user, each entry in tokens is a token named user!tokenid: note expire (0 or missing is never), privsep and comment.
2. For each token, GET /access/permissions with userid set to its name: each path it holds privileges on, as Proxmox works them out, and whether each propagates (1). privsep 0 holds all its user holds; privsep 1 only what both its own rows and its user give, so a row naming the token can promise more than it gets. An empty answer: it holds nothing.
3. GET /access/acl. The rows naming the token, or for privsep 0 its user and the user's groups (from step 1), give the role names to report.

Flag each token:
- Never expires.
- privsep 0: it is its user, whole. On root@pam that is all of the cluster.
- Holds a privilege that changes things, from step 2: any whose name does not end in .Audit (Sys.Syslog only reads too), on any path. On path / with propagate 1 it is everywhere: say so first.
- Expired (expire before now): it signs nothing in until its expiry is moved, but a service may still hold its secret; say so, and that removing it means a new secret for that service.
- No comment: nobody wrote down what it is for.

Report each token as name, expires (date or never), privsep, the paths and roles it holds, and its flags; tokens with no flag in one line at the end. Name every unread read and what it hides. Removing or narrowing a token is the operator's call.
