use async_graphql::{
    Context, EmptyMutation, Object, Schema, Subscription, FieldResult, Json,
};
use futures::Stream;
use std::sync::Arc;

pub mod subscriptions;
use axum::{
    routing::get,
    Router,
};
use async_graphql_axum::{GraphQLRequest, GraphQLResponse, GraphQLSubscription};
use serde::{Deserialize, Serialize};

pub mod complexity;
pub mod federation;

#[derive(Serialize, Deserialize, Clone)]
pub struct Asset {
    pub id: String,
    pub name: String,
    pub tvl: f64,
}

#[async_graphql::Object]
impl Asset {
    async fn id(&self) -> &str {
        &self.id
    }
    async fn name(&self) -> &str {
        &self.name
    }
    async fn tvl(&self) -> f64 {
        self.tvl
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Holder {
    pub address: String,
    pub balance: f64,
}

#[async_graphql::Object]
impl Holder {
    async fn address(&self) -> &str {
        &self.address
    }
    async fn balance(&self) -> f64 {
        self.balance
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct ComplianceSummary {
    pub asset_id: String,
    pub allowlist_count: i32,
}

#[async_graphql::Object]
impl ComplianceSummary {
    async fn asset_id(&self) -> &str {
        &self.asset_id
    }
    async fn allowlist_count(&self) -> i32 {
        self.allowlist_count
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct AssetTransfer {
    pub asset_id: String,
    pub from: String,
    pub to: String,
    pub amount: f64,
}

#[async_graphql::Object]
impl AssetTransfer {
    async fn asset_id(&self) -> &str {
        &self.asset_id
    }
    async fn from(&self) -> &str {
        &self.from
    }
    async fn to(&self) -> &str {
        &self.to
    }
    async fn amount(&self) -> f64 {
        self.amount
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct DividendEvent {
    pub asset_id: String,
    pub amount_per_share: f64,
}

#[async_graphql::Object]
impl DividendEvent {
    async fn asset_id(&self) -> &str {
        &self.asset_id
    }
    async fn amount_per_share(&self) -> f64 {
        self.amount_per_share
    }
}

pub struct QueryRoot;

#[Object]
impl QueryRoot {
    #[graphql(name = "_service")]
    async fn federation_service(&self) -> federation::Service {
        federation::Service
    }

    #[graphql(name = "_entities")]
    async fn federation_entities(
        &self,
        representations: Vec<Json<serde_json::Value>>,
    ) -> Vec<Option<federation::Entity>> {
        federation::resolve_entities(representations.into_iter().map(|value| value.0).collect())
    }

    async fn asset(&self, _ctx: &Context<'_>, id: String) -> FieldResult<Asset> {
        // Stub implementation
        Ok(Asset {
            id,
            name: "Tokenized Real Estate Fund".to_string(),
            tvl: 1500000.0,
        })
    }

    async fn assets(&self, _ctx: &Context<'_>, filter: Option<String>) -> FieldResult<Vec<Asset>> {
        // Stub implementation
        Ok(vec![Asset {
            id: "ASSET123".to_string(),
            name: "Tokenized Bond".to_string(),
            tvl: 500000.0,
        }])
    }

    async fn holder(&self, _ctx: &Context<'_>, address: String) -> FieldResult<Holder> {
        // Stub implementation
        Ok(Holder {
            address,
            balance: 100.5,
        })
    }

    async fn compliance_summary(&self, _ctx: &Context<'_>, id: String) -> FieldResult<ComplianceSummary> {
        // Stub implementation
        Ok(ComplianceSummary {
            asset_id: id,
            allowlist_count: 42,
        })
    }
}

pub struct SubscriptionRoot;

#[Subscription]
impl SubscriptionRoot {
    async fn asset_transfers(&self, ctx: &Context<'_>) -> async_graphql::Result<impl Stream<Item = AssetTransfer>> {
        subscriptions::typed_subscription::<AssetTransfer>(ctx, subscriptions::TOPIC_TRANSFERS)
    }

    async fn dividend_events(&self, ctx: &Context<'_>) -> async_graphql::Result<impl Stream<Item = DividendEvent>> {
        subscriptions::typed_subscription::<DividendEvent>(ctx, subscriptions::TOPIC_DIVIDENDS)
    }
}

pub type AppSchema = Schema<QueryRoot, EmptyMutation, SubscriptionRoot>;

#[utoipa::path(post, path="/graphql", tag="GraphQL", responses((status=200, description="GraphQL response")))]
pub(crate) async fn graphql_handler(schema: axum::extract::Extension<AppSchema>, req: GraphQLRequest) -> GraphQLResponse {
    schema.execute(req.into_inner()).await.into()
}

#[utoipa::path(get, path="/graphql", tag="GraphQL", responses((status=200, description="GraphiQL HTML")))]
pub(crate) async fn graphiql() -> axum::response::Html<String> {
    axum::response::Html(
        async_graphql::http::GraphiQLSource::build()
            .endpoint("/graphql")
            .subscription_endpoint("/graphql")
            .finish()
    )
}

pub fn create_graphql_router() -> Router {
    let bus = subscriptions::global_bus();
    let quota = Arc::new(subscriptions::ConnectionQuota::default());
    let verifier = subscriptions::hmac_verifier_from_env();
    let schema = complexity::apply_limits(Schema::build(QueryRoot, EmptyMutation, SubscriptionRoot))
        .data(bus)
        .data(quota)
        .finish();

    // Each connection authenticates in connection_init; a bad or expired token refuses it.
    let ws = GraphQLSubscription::new(schema.clone()).on_connection_init(move |payload: serde_json::Value| {
        let verifier = verifier.clone();
        async move { subscriptions::connection_data(verifier.as_ref(), &payload) }
    });

    Router::new()
        .route("/graphql", get(graphiql).post(graphql_handler))
        .route_service("/graphql/ws", ws)
        .layer(axum::extract::Extension(schema))
}
