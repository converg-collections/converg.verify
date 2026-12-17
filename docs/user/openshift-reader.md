# OpenShift reader setup

converg reads an OpenShift cluster through the Kubernetes API with its own
read-only credentials. This page shows how to create them and declare them on the
inventory host.

**An OpenShift PASS covers the cluster only.** The external router can
reject the route or install another route. Adding it to inventory does
not extend the check. Verify receipt, installation and withdrawal directly
on the router.

For `RouteAdvertisements`, converg reads object status, generated
configuration and node BGP state. A `FRRConfiguration` check alone
cannot prove route advertisement. A deletion check covers object absence
and selections unique to that object. Another object can still select the
same prefix. If the baseline has no matching object, converg uses the
selectors in the delete task. Stale selectors can omit affected nodes
or prefixes. An empty selection does not prove prefix withdrawal.
See [the recorded results](coverage.md#live-proof).

Install `requirements-openshift.txt` in the controller's Python environment. In an
execution environment, list that file in the Python dependencies of your
`execution-environment.yml`; the collection does not install it by default. Apply
[`files/openshift-reader.yml`](../../files/openshift-reader.yml), which ships with the
collection, with an administrator's kubeconfig, then build a
kubeconfig for `system:serviceaccount:openshift-frr-k8s:converg-reader` using a
short-lived token. The role grants only get and list on the seven observed resources.

Declare the reader on the inventory host:

```yaml
sno:
  ansible_connection: local
  converg_platform: openshift
  converg_kubeconfig: /secure/path/converg-reader.kubeconfig
  converg_context: converg-reader
  converg_credential_source: converg-reader
```

The host declaration selects credentials. Task arguments and ambient authentication
variables never select the observer's credentials. The reader reports the declared
credential source in its action result and in the stored cluster identity. This names
which configured credential was used; it does not authenticate the account name.

To explicitly reuse the automation's kubeconfig, point `converg_kubeconfig` at that
file and set `converg_credential_source: automation-kubeconfig-fallback`. That named
fallback is retained in the same output and evidence. No automatic fallback occurs.

The reader imports the client lazily. A missing client produces
`cluster_client_missing`. Client errors carry fixed text and, when available, the
HTTP status. Neither kubeconfig contents nor client exception bodies are retained.

The supported deployment is a single-node cluster. Multi-node operation has not been
certified. The observation evidence records the namespace UID, cluster ID, release
version, release image digest and API server. The identity read is shared by all
cluster obligations and does not enumerate advertisement members.
