use super::*;

pub(super) fn render(out: &mut String, snapshot: &QueueSnapshot, loopback_caller: bool) {
    let checks = &snapshot.update_checks;
    out.push_str("<section class=\"update-check\"><h2>Factory update check</h2>");
    if let Some(instance) = snapshot.check_instance.as_deref() {
        let form =
            include_str!("update_check.html").replace("{{instance}}", &escape_html(instance));
        if loopback_caller {
            out.push_str(&form);
        } else {
            // Loopback-only control: a signed-in remote
            // caller gets it disabled and named, never an
            // enabled button whose submit 403s.
            out.push_str(
                &form
                    .replace(
                        "<button type=\"submit\">",
                        "<button type=\"submit\" disabled>",
                    )
                    .replace(
                        "Loopback dashboard only.",
                        "Loopback dashboard only — disabled on this connection.",
                    ),
            );
        }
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
