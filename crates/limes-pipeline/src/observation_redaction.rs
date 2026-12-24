//! Belt and braces after parsing: the tool's lines are redacted before they are parsed, but decoding can reveal
//! what the raw text hid (a secret escaped as `\u0026` in JSON is plain once parsed). Every text field that is
//! stored or shown later is redacted again, so no secret reaches a finding, a fact, the API or MCP.

use limes_exec::Redactor;
use limes_scanners::Observation;

pub(crate) fn redact_observations(redactor: &Redactor, observations: &mut [Observation]) {
    for observation in observations {
        redact_observation(redactor, observation);
    }
}

pub(crate) fn redact_observation(redactor: &Redactor, observation: &mut Observation) {
    let clean = |text: &mut String| *text = redactor.redact(text);
    match observation {
        Observation::Finding {
            id,
            class,
            title,
            url,
            evidence,
            references,
            engine,
            ..
        } => {
            for text in [id, class, title, url, evidence] {
                clean(text);
            }
            references.iter_mut().for_each(clean);
            if let Some(engine) = engine {
                clean(&mut engine.label);
                engine.parameter.iter_mut().for_each(clean);
            }
        }
        Observation::HttpService(service) => {
            clean(&mut service.url);
            for text in [
                &mut service.title,
                &mut service.webserver,
                &mut service.redirect_location,
                &mut service.final_url,
            ]
            .into_iter()
            .flatten()
            {
                clean(text);
            }
            service.technologies.iter_mut().for_each(clean);
            if let Some(headers) = service.headers.as_mut() {
                headers.values_mut().for_each(clean);
            }
            for cookie in service.weak_cookies.iter_mut().flatten() {
                clean(&mut cookie.name);
            }
        }
        Observation::DiscoveredUrl { url, .. } => clean(url),
        Observation::Technology { url, name } => {
            clean(url);
            clean(name);
        }
        _ => {}
    }
}
