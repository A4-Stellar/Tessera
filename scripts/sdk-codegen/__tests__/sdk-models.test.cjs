"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const {
  parseRustModels,
  parseGoModels,
  parsePythonModels,
  parseCSharpModels,
  parseJavaModels,
} = require("../lib/sdk-models.cjs");

const kinds = (model) => Object.fromEntries(Object.entries(model.fields).map(([k, v]) => [k, v.kind]));

test("rust: serde structs, Option, Vec, rename and rename_all", () => {
  const models = parseRustModels(`
/// A holder.
#[derive(Debug, Serialize, Deserialize)]
pub struct Holder {
    pub address: String,
    /// Token balance.
    pub balance: String,
    pub share_percent: f64,
    pub ledger: u32,
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub tags: Vec<String>,
    #[serde(skip)]
    pub cache: u64,
}

#[serde(rename_all = "camelCase")]
pub struct Camel {
    pub total_supply: String,
}
`);
  assert.deepEqual(kinds(models.Holder), {
    address: "string",
    balance: "string",
    share_percent: "number",
    ledger: "integer",
    type: "string",
    tags: "array",
  });
  assert.equal(models.Holder.fields.ledger.bits, 32);
  assert.equal(models.Holder.fields.type.nullable, true);
  assert.deepEqual(Object.keys(models.Camel.fields), ["totalSupply"]);
});

test("go: json tags, pointers, omitempty, ,string and json:\"-\"", () => {
  const models = parseGoModels(`
type Asset struct {
	ID          uint64   \`json:"id"\`
	TotalSupply string   \`json:"total_supply"\`
	Valuation   int64    \`json:"valuation,string"\`
	IndexError  *string  \`json:"index_error,omitempty"\`
	Tags        []string \`json:"tags"\`
	internal    int
	Skipped     int      \`json:"-"\`
}
`);
  assert.deepEqual(kinds(models.Asset), {
    id: "integer",
    total_supply: "string",
    valuation: "string",
    index_error: "string",
    tags: "array",
  });
  assert.equal(models.Asset.fields.index_error.nullable, true);
});

test("python: pydantic fields, module aliases, unions and Field(alias=)", () => {
  const models = parsePythonModels(`
from typing import Annotated, Any
Uint32 = Annotated[int, Field(ge=0, le=4_294_967_295)]

class Base(BaseModel):
    model_config = ConfigDict(strict=True)

class Holder(Base):
    address: str
    balance: str
    share_percent: float
    ledger: Uint32
    note: str | None = None
    kind: str = Field(default="x", alias="type")
    data: Any

    def helper(self) -> int:
        return 1

class Status(str, Enum):
    OK = "ok"
`);
  assert.deepEqual(kinds(models.Holder), {
    address: "string",
    balance: "string",
    share_percent: "number",
    ledger: "integer",
    note: "string",
    type: "string",
    data: "any",
  });
  assert.equal(models.Holder.fields.note.nullable, true);
  assert.equal(models.Status, undefined);
});

test("csharp: records, snake_case naming policy, JsonPropertyName and JsonIgnore", () => {
  const models = parseCSharpModels(`
public sealed record AssetAnalytics
{
    public ulong AssetId { get; init; }
    public string TvlCents { get; init; } = "0";
    [JsonPropertyName("volume_24h")]
    public string Volume24H { get; init; } = "0";
    public IReadOnlyList<Holder> TopHolders { get; init; } = Array.Empty<Holder>();
    public double? SharePercent { get; init; }
    [JsonIgnore]
    public string Ignored { get; init; } = "";
}
`);
  assert.deepEqual(kinds(models.AssetAnalytics), {
    asset_id: "integer",
    tvl_cents: "string",
    volume_24h: "string",
    top_holders: "array",
    share_percent: "number",
  });
  assert.equal(models.AssetAnalytics.fields.asset_id.bits, 64);
  assert.equal(models.AssetAnalytics.fields.share_percent.nullable, true);
});

test("java: Jackson records and arbitrary-precision types", () => {
  const models = parseJavaModels(`
@JsonIgnoreProperties(ignoreUnknown = true)
public record Distribution(
    @JsonProperty("id") long id,
    @JsonProperty("total_amount") BigInteger totalAmount,
    @JsonProperty("claimed_percent") double claimedPercent,
    @JsonProperty("legs") List<Map<String, Object>> legs,
    @JsonProperty("data") JsonNode data,
    int unannotated) {
}
`);
  assert.deepEqual(kinds(models.Distribution), {
    id: "integer",
    total_amount: "decimal",
    claimed_percent: "number",
    legs: "array",
    data: "any",
    unannotated: "integer",
  });
});
