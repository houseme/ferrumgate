use axum::http::StatusCode;
use schemars::{JsonSchema, generate::SchemaSettings};
use serde_json::{Value, json};

use crate::{StreamPolicy, http::ApiErrorBody};

#[derive(Clone, Default)]
pub struct RouteModels {
    pub(crate) parameters: Vec<Value>,
    pub(crate) request: Option<Value>,
    pub(crate) response: Option<Value>,
    pub(crate) response_headers: serde_json::Map<String, Value>,
    pub(crate) error_responses: serde_json::Map<String, Value>,
    pub(crate) success_status: Option<StatusCode>,
    pub(crate) additional_success_status: Option<StatusCode>,
    pub(crate) stream: Option<StreamPolicy>,
}

impl RouteModels {
    /// Documents an optional request header carrying a string value.
    pub fn optional_header(mut self, name: &'static str, description: &'static str) -> Self {
        self.parameters.push(json!({
            "name": name, "in": "header", "required": false,
            "description": description, "schema": {"type": "string"}
        }));
        self
    }

    /// Documents an optional header on the success response.
    pub fn response_header(mut self, name: &'static str, description: &'static str) -> Self {
        self.response_headers.insert(
            name.to_owned(),
            json!({
                "description": description, "schema": {"type": "string"}
            }),
        );
        self
    }

    /// Documents an error returned in the standard management JSON shape.
    pub fn error_response(mut self, status: StatusCode, description: &'static str) -> Self {
        assert!(status.is_client_error() || status.is_server_error());
        self.error_responses.insert(
            status.as_str().to_owned(),
            json!({
                "description": description,
                "content": {"application/json": {"schema": schema::<ApiErrorBody>(true)}}
            }),
        );
        self
    }

    /// Documents the form-encoded fields of a query extractor.
    pub fn query<T: JsonSchema>(mut self) -> Self {
        let schema = schema::<T>(false);
        let properties = schema["properties"]
            .as_object()
            .expect("an API query model must have named fields");
        let required = schema["required"].as_array();
        self.parameters
            .retain(|parameter| parameter["in"] != "query");
        self.parameters
            .extend(properties.iter().map(|(name, field)| {
                let required = required.is_some_and(|keys| keys.iter().any(|key| key == name));
                json!({"name":name, "in":"query", "required":required, "schema":field})
            }));
        self
    }

    pub fn request<T: JsonSchema>(mut self) -> Self {
        self.request = Some(json!({"required":true, "content":{
            "application/json":{"schema":schema::<T>(false)}
        }}));
        self
    }

    /// Documents a raw byte stream that may be empty.
    pub fn binary_request(mut self) -> Self {
        self.request = Some(json!({"required":false, "content":{
            "application/octet-stream":{"schema":{"type":"string","format":"binary"}}
        }}));
        self
    }

    pub(crate) fn ignored_request_fields(mut self, names: &[&str]) -> Self {
        if !names.is_empty()
            && let Some(request) = &mut self.request
        {
            let model = &mut request["content"]["application/json"]["schema"];
            if model["properties"].is_null() {
                model["properties"] = json!({});
            }
            let properties = model["properties"]
                .as_object_mut()
                .expect("named item properties");
            for &name in names {
                properties.entry(name).or_insert_with(|| json!({}));
            }
        }
        self
    }

    pub fn response<T: JsonSchema>(mut self) -> Self {
        self.response = Some(json!({"application/json":{"schema":schema::<T>(true)}}));
        self
    }

    /// Documents a binary response without setting a streaming policy.
    pub fn binary_response(mut self) -> Self {
        self.response = Some(
            json!({"application/octet-stream":{"schema":{"type":"string","format":"binary"}}}),
        );
        self
    }

    /// Overrides the documented success status (200 by default).
    pub fn response_status(mut self, status: StatusCode) -> Self {
        assert!(
            status.is_success(),
            "a success response requires a 2xx status"
        );
        self.success_status = Some(status);
        self
    }

    /// Documents a second successful status with the same content and headers.
    pub fn additional_success_status(mut self, status: StatusCode) -> Self {
        assert!(
            status.is_success(),
            "a success response requires a 2xx status"
        );
        self.additional_success_status = Some(status);
        self
    }

    pub fn stream(mut self, policy: StreamPolicy, media: &[&str]) -> Self {
        self.stream = Some(policy);
        self.response = Some(Value::Object(
            media
                .iter()
                .map(|mime| {
                    (
                        (*mime).to_owned(),
                        json!({"schema":{"type":"string","format":"binary"}}),
                    )
                })
                .collect(),
        ));
        self
    }
}

#[derive(serde::Serialize, JsonSchema)]
pub(crate) struct OkResponse {
    pub ok: bool,
}

fn schema<T: JsonSchema>(response: bool) -> Value {
    let settings = SchemaSettings::openapi3().with(|settings| {
        settings.meta_schema = None;
        settings.inline_subschemas = true;
    });
    let settings = if response {
        settings.for_serialize()
    } else {
        settings
    };
    settings
        .into_generator()
        .into_root_schema_for::<T>()
        .to_value()
}
