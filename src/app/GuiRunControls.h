// GuiRunControls.h - workload and worker count controls for the Windows GUI.
#pragma once
#include "core/Common.h"

constexpr int kWorkloadControl = 30;
constexpr int kThreadsControl = 31;
constexpr int kRunOptionsTop = 124;

void CreateRunControls(HWND parent, HFONT font);
void SyncRunControls();
bool UsesModeWorkload();
int SelectedGuiMode(int mixedMode);
void ApplyGuiThreadCount();
