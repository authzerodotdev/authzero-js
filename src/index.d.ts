export type Clock = () => number;
export type Fetch = (address: string, init: RequestInit) => Promise<Response>;
export type Algorithm = "ES256" | "ES384" | "RS256" | "PS256" | "EdDSA";

export type RefusalCode =
  | "missing_token"
  | "invalid_token"
  | "invalid_dpop_proof"
  | "insufficient_scope"
  | "timestamp_too_old"
  | "timestamp_too_new"
  | "bad_signature"
  | "duplicate_id";

export class Refusal extends Error {
  constructor(code: RefusalCode, reason: string);
  readonly code: RefusalCode;
  readonly reason: string;
}

export class Problem extends Error {
  private constructor();
  readonly status: number;
  readonly code: string;
  readonly title: string;
  readonly detail: string;
  readonly retryAfter: number;
  readonly body: Record<string, unknown> | null;
}

export interface SeenStore {
  add(id: string, until: number): Promise<boolean>;
  remove(id: string): Promise<void>;
}

export class MemoryStore implements SeenStore {
  constructor(now?: Clock);
  add(id: string, until: number): Promise<boolean>;
  remove(id: string): Promise<void>;
}

export interface Runtime {
  fetch?: Fetch;
  now?: Clock;
}

export type PrivateKey = string | JsonWebKey;

export type Credential =
  | { clientId: string; clientSecret: string; privateKey?: undefined }
  | { clientId: string; privateKey: PrivateKey; clientSecret?: undefined };

type NoCredential = { clientId?: string; clientSecret?: undefined; privateKey?: undefined };

export type VerifierOptions = Runtime &
  (Credential | NoCredential) & {
    issuer: string;
    audience: string;
    scopes?: string[];
    algorithms?: Algorithm[];
    requireDPoP?: boolean;
    proofs?: SeenStore;
  };

export interface Token {
  readonly id: string;
  readonly subject: string;
  readonly clientId: string;
  readonly tenant: string;
  readonly scopes: string[];
  readonly entitlements: string[];
  readonly actors: string[];
  readonly authorizationDetails: Array<{ type: string } & Record<string, unknown>>;
  readonly issuedAt: Date | null;
  readonly expiresAt: Date;
  readonly keyThumbprint: string;
  readonly claims: Record<string, unknown>;
}

export interface Needs {
  scopes?: string[];
}

export interface Answer {
  status: number;
  headers: Record<string, string>;
  body: string;
}

export interface NodeRequest {
  method?: string | undefined;
  url?: string | undefined;
  headers: Record<string, string | string[] | undefined>;
}

export interface NodeResponse {
  writeHead(status: number, headers?: Record<string, string>): { end(body?: string): unknown };
}

export class Verifier {
  constructor(options: VerifierOptions);
  readonly audience: string;
  readonly metadataPath: string;
  verify(token: string, needs?: Needs): Promise<Token>;
  verifyRequest(request: Request, needs?: Needs): Promise<Token>;
  verifyNode(req: NodeRequest, needs?: Needs): Promise<Token>;
  protect<Rest extends unknown[]>(
    handler: (request: Request, token: Token, ...rest: Rest) => Response | Promise<Response>,
    needs?: Needs,
  ): (request: Request, ...rest: Rest) => Promise<Response>;
  protectNode(needs?: Needs): (req: NodeRequest & { token?: Token }, res: NodeResponse, next: () => void) => Promise<void>;
  refusal(error: unknown, options?: Needs & { authorization?: string | null }): Answer;
  metadata(): Record<string, unknown>;
  serveMetadata(request: Request): Response;
  serveMetadataNode(req: NodeRequest, res: NodeResponse): void;
}

export interface WebhooksOptions extends Runtime {
  keys?: string[];
  keySet?: string;
  seen?: SeenStore;
}

export interface Event<Data = Record<string, unknown>> {
  id: string;
  source: string;
  type: string;
  subject?: string;
  time: string;
  applicationid?: string;
  orgid?: string;
  sequence?: number;
  data: Data;
}

export class Webhooks {
  constructor(options: WebhooksOptions);
  verify(headers: Headers | Record<string, string | string[] | undefined>, body: string | Uint8Array): Promise<void>;
  handler(handle: (event: Event) => unknown): (request: Request) => Promise<Response>;
  nodeHandler(handle: (event: Event) => unknown): (req: NodeRequest & AsyncIterable<Uint8Array>, res: NodeResponse) => Promise<void>;
}

export interface AccessToken {
  readonly value: string;
  readonly type: "Bearer" | "DPoP";
  readonly scopes: string[];
  readonly expiresAt: Date;
}

export type ServiceOptions = Runtime & Credential & { issuer: string; resource?: string; scopes?: string[]; dpop?: boolean };

export class Service {
  constructor(options: ServiceOptions);
  token(): Promise<AccessToken>;
  headers(method: string, address: string): Promise<Record<string, string>>;
  call<Out = unknown>(method: string, address: string, body?: unknown): Promise<Out>;
}

export interface Entity {
  type: string;
  id: string;
  properties?: Record<string, unknown>;
}

export interface Question {
  subject: Entity;
  action: { name: string; properties?: Record<string, unknown> };
  resource: Entity;
  context?: Record<string, unknown>;
}

export interface Decision {
  readonly allowed: boolean;
  readonly context: Record<string, unknown>;
}

export class Decisions {
  constructor(options: ServiceOptions);
  evaluate(question: Question): Promise<Decision>;
  evaluateAll(questions: Question[]): Promise<Decision[]>;
}

export type ManagementOptions = Runtime & Credential & { issuer?: string; resource?: string; scopes?: string[] };

export class Management {
  constructor(options: ManagementOptions);
  call<Out = unknown>(method: string, path: string, body?: unknown): Promise<Out>;
  mcpServers(application: string): McpServers;
}

export interface McpPlanUse {
  route: string;
  operations: string[];
}

export interface McpServerSettings {
  name?: string;
  instructions?: string;
  domain?: string;
  plans?: McpPlanUse[];
}

export interface McpServer {
  readonly key: string;
  readonly name: string;
  readonly instructions: string;
  readonly paused: boolean;
  readonly url: string;
  readonly domain: string;
  readonly routes: Array<{ route: string; permissions: string[] }>;
  readonly tools: McpTool[];
  readonly plans: Array<McpPlanUse & { closed: string[] }>;
  readonly warnings: Array<{ code: "many_tools" | "similar_tools"; tools?: string[] }>;
  readonly created_at: string;
}

export interface McpTool {
  readonly name: string;
  readonly title: string;
  readonly says: string;
  readonly route: string;
  readonly state: "draft" | "open" | "not_given";
  readonly changes: boolean;
  readonly scopes: string[];
  readonly latest_version: number;
  readonly published_version?: number;
  readonly created_at: string;
}

export type McpToolSource = { language?: string; name: string } & Record<string, unknown>;

export interface McpToolProblem {
  at: string;
  message: string;
}

export interface McpToolCheck {
  readonly problems: McpToolProblem[];
  readonly weak: McpToolProblem[];
  readonly definition?: Record<string, unknown>;
}

export interface ApiDescription {
  readonly title: string;
  readonly version: string;
  readonly server: string;
  readonly operations: Array<{ operation: string; method: string; path: string; says?: string; tool?: string; reason?: string }>;
  readonly unnamed: number;
  readonly unfit: Array<{ mcp_server: string; tool: string; version: number; problems: McpToolProblem[] }>;
  readonly created_at: string;
}

export interface McpPlan {
  readonly id: string;
  readonly route: string;
  readonly source: Record<string, unknown>;
  readonly uses: number;
  readonly first_used_at: string;
  readonly last_used_at: string;
}

export class McpServers {
  constructor(management: Management, application: string);
  list(): Promise<McpServer[]>;
  get(key: string): Promise<McpServer>;
  create(server: McpServerSettings & { key: string }): Promise<McpServer>;
  change(key: string, changes: McpServerSettings & { paused?: boolean }): Promise<McpServer>;
  delete(key: string): Promise<void>;
  describeApi(route: string, openApi: string): Promise<ApiDescription>;
  allow(key: string, route: string, permissions: string[]): Promise<void>;
  disallow(key: string, route: string): Promise<void>;
  draft(route: string, operation: string): Promise<McpToolSource>;
  check(route: string, source: McpToolSource): Promise<McpToolCheck>;
  publish(key: string, route: string, source: McpToolSource): Promise<McpTool>;
  version(key: string, tool: string, version: number): Promise<McpToolSource>;
  unpublish(key: string, tool: string): Promise<void>;
  deleteTool(key: string, tool: string): Promise<void>;
  plans(key: string): Promise<McpPlan[]>;
  forgetPlan(key: string, plan: string): Promise<void>;
}
