package snclient

import (
	"context"
	"fmt"
	"strings"

	"github.com/consol-monitoring/snclient/pkg/utils"
	"github.com/sni/shelltoken"
)

type CheckAlias struct {
	noCopy  noCopy
	command string
	args    []string // arguments supplied by the alias itself
	config  *ConfigSection
}

func (a *CheckAlias) Build() *CheckData {
	return &CheckData{
		name:            a.command,
		argsPassthrough: true,
	}
}

func (a *CheckAlias) Check(ctx context.Context, snc *Agent, check *CheckData, _ []Argument) (res *CheckResult, err error) {
	cmdArgs := a.args
	if strings.Contains(utils.JoinQuoted(a.args), "$ARG") {
		log.Debugf("command before macros expanded: %s %s", a.command, utils.JoinQuoted(a.args))
		macros := map[string]string{
			"ARGS": strings.Join(check.rawArgs, " "),
		}
		for i := range check.rawArgs {
			macros[fmt.Sprintf("ARG%d", i+1)] = check.rawArgs[i]
		}
		fillEmptyArgMacros(macros)

		// expand per argument so $ARGn values with spaces stay in one argument
		// only $ARGS can hold multiple arguments and needs re-splitting
		cmdArgs = make([]string, 0, len(a.args))
		for _, arg := range a.args {
			expanded := ReplaceRuntimeMacros(arg, check.timezone, macros)
			log.Debugf("command after macros expanded: %s %s", a.command, expanded)
			if strings.Contains(arg, "$ARGS") {
				split, err := shelltoken.SplitQuotes(expanded, shelltoken.Whitespace)
				if err != nil {
					return nil, fmt.Errorf("error parsing command: %s", err.Error())
				}
				cmdArgs = append(cmdArgs, split...)
			} else {
				cmdArgs = append(cmdArgs, expanded)
			}
		}
	}
	statusResult, _ := snc.runCheck(ctx, a.command, cmdArgs, check.timeout, nil, true, true)

	statusResult.ParsePerformanceDataFromOutputCond(a.command, a.config)

	return statusResult, nil
}
