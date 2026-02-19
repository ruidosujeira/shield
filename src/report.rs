use crate::analyzer::Finding;

/// Intermediate struct for passing analysis results to the reporter.
pub struct ScriptReport<'a> {
    pub script_name: &'a str,
    pub script_content: &'a str,
    pub findings: Vec<Finding>,
    pub source_files: Vec<(&'a str, &'a str)>,
}
