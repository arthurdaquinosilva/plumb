# Security policy

## Supported versions

Only the latest release gets security fixes.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private vulnerability reporting instead: on the repository, open
**Security → Report a vulnerability**. You should hear back within a week. Include steps to reproduce and the impact
you expect.

## What is in scope

plumb talks to servers it does not control, about an address the user chose. It must never do more than that:

- **What is sent.** plumb sends packets only to the address given and to what reaching it requires (resolvers, name
  servers, routers on the way, redirects), as the README's *What is sent* lists, at the rates it gives. Probing other
  addresses, scanning ports, or sending more than listed is in scope.
- **Text from the network is hostile.** Names, DNS records, certificates, headers and router names are chosen by
  whoever runs the other side. Bugs where such text moves the cursor, changes colours, sets the terminal's title,
  reorders text, crashes plumb or makes it allocate without bound are in scope. So is a recording that does.
- **Credentials.** plumb drops the login of a URL before anything is sent, sends no cookies and no `Authorization`
  header, and keeps neither from answers. A credential that is sent, shown or recorded is in scope.
- **Certificates.** To explain a bad certificate, plumb completes the handshake without verification. It then sends
  nothing over that connection, and follows no redirect over one. Anything sent over an unverified connection is in
  scope.
- **Redirects** are followed at most 5 times, never to another scheme than http or https, and never from a public
  address to a private one, so that a server cannot make plumb probe your network.
- **Files plumb writes** (recordings, crash reports, the debug log, the remembered view) are readable only by you, and
  a recording never replaces an existing file. Recordings hold this machine's addresses and the routers near it.
- **No root.** plumb needs none, and must not ask for it.

Out of scope: what the network itself reveals to those on it, such as the names you look up to your resolver.
