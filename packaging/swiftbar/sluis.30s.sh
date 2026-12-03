#!/usr/bin/env bash
# <xbar.title>sluis</xbar.title>
# <xbar.desc>Menu bar status and controls for the `brew services` sluis proxy.</xbar.desc>
# <swiftbar.hideAbout>true</swiftbar.hideAbout>
# SwiftBar / xbar plugin: copy to the plugin folder (30 s refresh by file name).
# The service is the formula's: `brew services start sluis`.
export PATH=/opt/homebrew/bin:/usr/local/bin:$PATH
LOG="$(brew --prefix)/var/log/sluis-proxy.log"
STATE="${XDG_STATE_HOME:-$HOME/.local/state}/sluis/log"
BREW="$(command -v brew)"

if launchctl print "gui/$(id -u)/homebrew.mxcl.sluis" 2>/dev/null | grep -q "state = running"; then
  echo "| sfimage=lock.fill"
  echo "---"
  echo "sluis proxy: running | color=green"
else
  echo "| sfimage=lock.open.fill"
  echo "---"
  echo "sluis proxy: stopped | color=red"
fi
command -v sluis >/dev/null && sluis status 2>&1 | sed 's/^/  /; s/$/ | font=Menlo size=11/'
echo "---"
echo "Start | shell=$BREW param1=services param2=start param3=sluis refresh=true terminal=false"
echo "Stop | shell=$BREW param1=services param2=stop param3=sluis refresh=true terminal=false"
echo "Restart | shell=$BREW param1=services param2=restart param3=sluis refresh=true terminal=false"
echo "---"
echo "Open the log | shell=/usr/bin/open param1=-a param2=Console param3=$LOG terminal=false"
echo "Open the log tables | shell=/usr/bin/open param1=$STATE terminal=false"
