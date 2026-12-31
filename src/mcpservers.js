import { Problem } from "./errors.js";

const toolNotFound = "mcp_tool_not_found";
const path = (...parts) => parts.map((p) => `/${encodeURIComponent(p)}`).join("");

export class McpServers {
  #management;
  #base;

  constructor(management, application) {
    this.#management = management;
    this.#base = `${path("applications", application)}/relay`;
  }

  #call(method, parts, body) {
    return this.#management.call(method, this.#base + path(...parts), body);
  }

  async list() {
    return (await this.#call("GET", ["mcp-servers"])).mcp_servers;
  }

  get(key) {
    return this.#call("GET", ["mcp-servers", key]);
  }

  create(server) {
    return this.#call("POST", ["mcp-servers"], server);
  }

  change(key, changes) {
    return this.#call("PATCH", ["mcp-servers", key], changes);
  }

  async delete(key) {
    await this.#call("DELETE", ["mcp-servers", key]);
  }

  describeApi(route, openApi) {
    return this.#call("PUT", ["routes", route, "api-description"], { document: openApi });
  }

  async allow(key, route, permissions) {
    await this.#call("PUT", ["routes", route, "mcp-servers", key], { permissions });
  }

  async disallow(key, route) {
    await this.#call("DELETE", ["routes", route, "mcp-servers", key]);
  }

  async draft(route, operation) {
    return (await this.#call("GET", ["routes", route, "api-description", "operations", operation])).source;
  }

  check(route, source) {
    return this.#call("POST", ["routes", route, "api-description", "check"], { source });
  }

  async publish(key, route, source) {
    if (typeof source?.name !== "string" || !source.name) throw new TypeError("a tool is an object with a name");
    const tools = ["mcp-servers", key, "tools"];
    const tool = [...tools, source.name];
    const { version } = await this.#call("POST", [...tool, "versions"], { route, source }).catch(async (error) => {
      if (!(error instanceof Problem) || error.code !== toolNotFound) throw error;
      await this.#call("POST", tools, { route, source });
      return { version: 1 };
    });
    return this.#call("PUT", [...tool, "publication"], { version });
  }

  async version(key, tool, version) {
    return (await this.#call("GET", ["mcp-servers", key, "tools", tool, "versions", version])).source;
  }

  async unpublish(key, tool) {
    await this.#call("DELETE", ["mcp-servers", key, "tools", tool, "publication"]);
  }

  async deleteTool(key, tool) {
    await this.#call("DELETE", ["mcp-servers", key, "tools", tool]);
  }

  async plans(key) {
    return (await this.#call("GET", ["mcp-servers", key, "plans"])).plans;
  }

  async forgetPlan(key, plan) {
    await this.#call("DELETE", ["mcp-servers", key, "plans", plan]);
  }
}
