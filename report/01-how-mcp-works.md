# How MCP Works

**MCP Security Research — Personal Project | Research (1/2)**

## 1. Getting to know MCP

Over the past couple of years, language models have shifted from systems that produce
answers to systems that can take actions. Instead of only responding to questions, an AI
agent can now read files, query databases, use cloud services, and invoke external tools.

Enabling these capabilities requires a mechanism that connects the model to the systems it
is meant to operate on. One such solution is the Model Context Protocol, or MCP.

MCP is an open protocol that defines a uniform way for AI applications to communicate with
external tools and data sources. You can think of it as a kind of USB-C for the AI world:
instead of building a separate integration for every service, you use a shared interface
that lets different systems work together.

The operational benefit is clear, but it also creates a security challenge. Once a model is
granted access to external systems, a mistake or a manipulation of its decision-making can
turn a wrong output into a real action on a system.

In other words, the question is no longer only what the model will answer, but also what it
is capable of doing — with which permissions, and which resources it can reach.

## 2. Protocol structure

The MCP architecture is based on three main components.

The **Host** is the application that runs the AI environment and manages the connections to
tools — for example, a development environment that includes an AI agent.

The **Client** is the communication component that manages the connection with a specific
MCP server.

The **Server** is the service that actually provides the capabilities. Such a server can
expose tools for reading files, running queries, analyzing logs, or working with cloud
services.

An MCP server can provide three main kinds of capability:

**Tools** are actions the agent can invoke — for example, searching a database, analyzing a
file, or creating a task.

**Resources** are information sources the server exposes, such as documents, files, and
content from repositories.

**Prompts** are instruction templates that can be used as part of the workflow.

This separation matters for security research, because each component can introduce external
information into the agent's environment. Some of it is meant to describe an action, some to
provide data — but none of it is supposed to automatically gain the authority to override
the user's instructions.

## 3. How is a tool called?

Consider a scenario where a user asks an AI agent to inspect an application's logs and
identify suspicious activity.

First, the application connects to an MCP server that provides log-analysis capabilities. The
connection is established through a handshake: the client sends an `initialize` request
declaring its protocol version and capabilities, the server returns its own capabilities,
and the client acknowledges with a `notifications/initialized` message. Only then does the
client request the list of available tools via `tools/list`.

Each tool is described by a name, a description, and an input schema. For example, a server
can offer a tool called `analyze_logs` that takes a file path and returns a summary of
anomalous events.

When the model decides to use the tool, the client sends a `tools/call` request over
JSON-RPC:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "analyze_logs",
    "arguments": {
      "source": "application.log"
    }
  }
}
```

The server receives the request, runs the action, and returns a result.

From a security standpoint, there are two points here that deserve attention.

The first is that the model relies on information the server provided in order to understand
what the tool does. The second is that the action is executed in the server's environment,
under the permissions available to it.

Therefore, even if the user requested a relatively simple action, the potential impact of
invoking the tool depends on the server's permissions and on how it implements the action.
These two points — the model trusting server-supplied text, and the tool running with the
server's privileges — are the foundation of the security risks discussed in the companion
document (`02-security-risks`).