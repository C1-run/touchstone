use touchstone_core::buyer::verify_request;
use touchstone_core::jsonutil::go_string;
use touchstone_core::model::BuyerRequest;

const PAGE_TEMPLATE: &str = include_str!("../assets/buyer-approve.html");
const PAGE_SCRIPT: &str = include_str!("../assets/buyer-sign.js");

/// Render a single self-contained HTML page that lets the buyer verify the
/// packet and sign it in a browser. The packet must already verify: shipping a
/// page built from an unverified packet would show the buyer a scope the
/// operator never signed.
pub fn render_page(request: &BuyerRequest) -> Result<String, String> {
    verify_request(request)?;
    let json = go_string(request).map_err(|e| e.to_string())?;
    // `<` never appears outside a JSON string here, so escaping it keeps the
    // JSON valid and makes a literal `</script>` impossible.
    let json = json.replace('<', "\\u003c");
    Ok(PAGE_TEMPLATE
        .replace("__TOUCHSTONE_REQUEST__", &json)
        .replace("__TOUCHSTONE_JS__", PAGE_SCRIPT))
}
