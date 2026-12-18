use super::*;

pub(super) fn render(out: &mut String, snapshot: &QueueSnapshot) {
    let checks = &snapshot.update_checks;
    out.push_str("<section class=\"update-check\"><h2>Factory update check</h2>");
    if let Some(instance) = snapshot.check_instance.as_deref() {
        out.push_str(
            &include_str!("update_check.html").replace("{{instance}}", &escape_html(instance)),
        );
    } else {
        out.push_str("<p>Checks require a verified OBS instance and a single Factory target.</p>");
    }
    if !checks.is_empty() {
        out.push_str(
            "<details><summary>Recent checks · refresh for results</summary><ol reversed>",
        );
        for check in checks.iter().rev() {
            out.push_str(&format!(
                "<li>#{id} <strong>{package}</strong> · {label} · {instance}</li>",
                id = check.id,
                instance = escape_html(&check.instance),
                package = escape_html(&check.package),
                label = escape_html(&check.label)
            ));
        }
        out.push_str("</ol></details>");
    }
    out.push_str("</section>");
}
