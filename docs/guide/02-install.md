# Installation

PrivX MCP Server is a single binary configured with a TOML file, environment variables, or both. That makes it easy to run almost anywhere: as a plain process, a `systemd` service, a container, or a Kubernetes workload. There is no recommended deployment method; choose whatever fits your environment and operational practices.

This guide assumes you have a working knowledge of PrivX administration. In particular, you should know how to set up API client access in PrivX and how to create an external token provider, since the server needs both to talk to PrivX. See [PrivX configuration](../reference/server/privx.md) for the API client and [External token provider](../reference/server/privx-token-provider.md) for registering the provider.

## Where to go next

- **Production deployment**: see [Deployment](../../deploy/README.md) for the available deployment options and examples.
- **Try it out**: use the [Local Docker demo](../../deploy/docker/demo/README.md), which bundles a Keycloak login flow.
- **Development setup**: see [Development](../development/DEVELOPMENT.md) for building from source and running locally.

Whichever route you take, fill in the required settings as described in [Configure the server](03-configure.md).

## Navigation
**Previous**: [Connect to an already running server](01-connect.md)

**Next**: [Configure the server](03-configure.md)

---

**Overview**: [Documents Hub](../README.md)
