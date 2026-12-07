import React, { useState, useEffect, useRef } from "react";
import { Sidebar } from "./components/layout/Sidebar";
import { TopBar } from "./components/layout/TopBar";
import { JobTray } from "./components/layout/JobTray";
import { OverviewPage } from "./pages/OverviewPage";
import { ProgramsPage } from "./pages/ProgramsPage";
import { AssetsPage } from "./pages/AssetsPage";
import { JobsPage } from "./pages/JobsPage";
import { TrafficPage } from "./pages/TrafficPage";
import { TestPlannerPage } from "./pages/TestPlannerPage";
import { FindingsPage } from "./pages/FindingsPage";
import { ReportsPage } from "./pages/ReportsPage";
import { CoverageReconPage } from "./pages/CoverageReconPage";
import { ToolchainPage } from "./pages/ToolchainPage";
import { SettingsPage } from "./pages/SettingsPage";
import { Program, Asset, Finding, Job, ipc } from "./services/ipc";

export const App: React.FC = () => {
  const [currentTab, setCurrentTab] = useState<string>("overview");
  const [programs, setPrograms] = useState<Program[]>([]);
  const [selectedProgramId, setSelectedProgramId] = useState<string>("");
  const [assets, setAssets] = useState<Asset[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [jobs, setJobs] = useState<Job[]>([]);
  const [searchQuery, setSearchQuery] = useState<string>("");
  const programDataRequest = useRef(0);
  const [programDataLoading, setProgramDataLoading] = useState(false);
  const [programDataError, setProgramDataError] = useState(false);

  useEffect(() => {
    loadPrograms();
  }, []);

  useEffect(() => {
    if (selectedProgramId) void loadProgramData(selectedProgramId);
    else {
      setAssets([]);
      setFindings([]);
      setJobs([]);
      setProgramDataLoading(false);
    }
    return () => {
      programDataRequest.current += 1;
    };
  }, [selectedProgramId]);

  const selectProgram = (programId: string) => {
    programDataRequest.current += 1;
    setAssets([]);
    setFindings([]);
    setJobs([]);
    setProgramDataError(false);
    setProgramDataLoading(Boolean(programId));
    setSelectedProgramId(programId);
  };

  const loadPrograms = async () => {
    const list = await ipc.sendCommand<Program[]>("programs.list");
    setPrograms(list);
    if (list.length > 0 && !selectedProgramId) {
      setSelectedProgramId(list[0].id);
    }
  };

  const loadProgramData = async (pid: string) => {
    const requestId = ++programDataRequest.current;
    setProgramDataLoading(true);
    setProgramDataError(false);
    try {
      const [assetList, findingList, jobList] = await Promise.all([
        ipc.sendCommand<Asset[]>("assets.list", { program_id: pid }),
        ipc.sendCommand<Finding[]>("findings.list", { program_id: pid }),
        ipc.sendCommand<Job[]>("jobs.list", { program_id: pid }),
      ]);
      if (requestId !== programDataRequest.current) return;
      setAssets(assetList);
      setFindings(findingList);
      setJobs(jobList);
    } catch {
      if (requestId !== programDataRequest.current) return;
      setAssets([]);
      setFindings([]);
      setJobs([]);
      setProgramDataError(true);
    } finally {
      if (requestId === programDataRequest.current) setProgramDataLoading(false);
    }
  };


  const normalizedSearch = searchQuery.trim().toLocaleLowerCase();
  const visibleAssets = normalizedSearch
    ? assets.filter((asset) =>
        [asset.display_value, asset.canonical_value, asset.asset_type]
          .filter(Boolean)
          .join(" ")
          .toLocaleLowerCase()
          .includes(normalizedSearch),
      )
    : assets;
  const visibleFindings = normalizedSearch
    ? findings.filter((finding) =>
        [
          finding.title,
          finding.category,
          finding.severity,
          finding.status,
          finding.impact,
          finding.actual_behavior,
          finding.expected_behavior,
          finding.reproduction_steps_md,
        ]
          .filter(Boolean)
          .join(" ")
          .toLocaleLowerCase()
          .includes(normalizedSearch),
      )
    : findings;

  const activeProgram = programs.find((p) => p.id === selectedProgramId);
  const activeJobCount = jobs.filter((j) => j.status === "running" || j.status === "validating_scope").length;

  return (
    <div className="app-container">
      <Sidebar
        currentTab={currentTab}
        onSelectTab={setCurrentTab}
        programs={programs}
        selectedProgramId={selectedProgramId}
        onSelectProgram={selectProgram}
      />
      <div className="main-content">
        <TopBar
          activeProgram={activeProgram}
          searchQuery={searchQuery}
          onSearchChange={setSearchQuery}
          activeJobCount={activeJobCount}
        />
        {programDataLoading && <div role="status" className="card">Loading the selected program’s local data…</div>}
        {programDataError && (
          <div role="alert" className="card">
            Could not load the selected program’s local data. Please try again or select the program again.
          </div>
        )}
        {currentTab === "overview" && (
          <OverviewPage
            program={activeProgram}
            assets={assets}
            findings={findings}
            jobs={jobs}
            onNavigate={setCurrentTab}
            onRefreshData={() => selectedProgramId && loadProgramData(selectedProgramId)}
          />
        )}
        {currentTab === "programs" && (
          <ProgramsPage
            programs={programs}
            activeProgramId={selectedProgramId}
            onRefreshPrograms={loadPrograms}
          />
        )}
        {currentTab === "assets" && (
          <AssetsPage
            program={activeProgram}
            assets={visibleAssets}
            searchQuery={searchQuery}
          />
        )}
        {currentTab === "jobs" && (
          <JobsPage
            program={activeProgram}
            jobs={jobs}
            onRefreshJobs={() => selectedProgramId && loadProgramData(selectedProgramId)}
          />
        )}
        {currentTab === "traffic" && (
          <TrafficPage
            program={activeProgram}
            onRefreshData={() => selectedProgramId && loadProgramData(selectedProgramId)}
          />
        )}
        {currentTab === "planner" && (
          <TestPlannerPage program={activeProgram} />
        )}
        {currentTab === "findings" && (
          <FindingsPage
            program={activeProgram}
            findings={visibleFindings}
            searchQuery={searchQuery}
            onRefreshFindings={() => selectedProgramId && loadProgramData(selectedProgramId)}
          />
        )}
        {currentTab === "reports" && (
          <ReportsPage
            program={activeProgram}
            findings={findings}
            assets={assets}
          />
        )}
        {currentTab === "coverage" && (
          <CoverageReconPage program={activeProgram} findings={findings} />
        )}
        {currentTab === "toolchain" && (
          <ToolchainPage />
        )}
        {currentTab === "settings" && (
          <SettingsPage program={activeProgram} />
        )}
        <JobTray jobs={jobs} />
      </div>
    </div>
  );
};
