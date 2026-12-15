package harness

import (
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/privateerproj/privateer-sdk/waiver"
)

// waiverNow is replaced in tests.
var waiverNow = time.Now

// waiverCmd returns `pvtr waiver`, the commands that read a waiver file and check
// a run's results against it.
func waiverCmd(writerFn func() Writer) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "waiver",
		Short: "Accept known findings, with a reason and an expiry date.",
		Long: "Accept known findings for a limited time, so a CI job fails only on the rest.\n\n" +
			"Waivers are kept in a YAML file, ./" + waiver.DefaultFile + " unless --file says otherwise. " +
			"Commit it, so that accepting a finding is reviewed like any other change. A waiver never " +
			"changes the results a run writes.",
		Args: waiverArgs(cobra.NoArgs),
	}
	cmd.PersistentFlags().StringP("file", "f", waiver.DefaultFile, "Waiver file")
	cmd.AddCommand(waiverListCmd(writerFn), waiverCheckCmd(writerFn))
	setWaiverUsageErrors(cmd)
	return cmd
}

// setWaiverUsageErrors gives a flag mistake the usage exit code, on cmd and
// every command under it.
func setWaiverUsageErrors(cmd *cobra.Command) {
	cmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return &ExitCodeError{Code: BadUsage, Err: err}
	})
}

// waiverArgs is validate with the usage exit code.
func waiverArgs(validate cobra.PositionalArgs) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if err := validate(cmd, args); err != nil {
			return &ExitCodeError{Code: BadUsage, Err: err}
		}
		return nil
	}
}

func waiverUsage(format string, args ...any) error {
	return &ExitCodeError{Code: BadUsage, Err: fmt.Errorf(format, args...)}
}

// waiverFailure is for a file or results that cannot be read or written, which
// a script has to be able to tell from a finding.
func waiverFailure(err error) error {
	return &ExitCodeError{Code: InternalError, Err: err}
}

// waiverRun gives a command its writer and flushes it.
func waiverRun(writerFn func() Writer, run func(cmd *cobra.Command, args []string, out io.Writer) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		w := writerFn()
		defer func() { _ = w.Flush() }()
		return run(cmd, args, w)
	}
}

func waiverJSON(w io.Writer, value any) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		return waiverFailure(fmt.Errorf("writing JSON: %w", err))
	}
	return nil
}

func waiverListCmd(writerFn func() Writer) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:          "list",
		Short:        "List waivers and when they expire.",
		Args:         waiverArgs(cobra.NoArgs),
		SilenceUsage: true,
		RunE: waiverRun(writerFn, func(cmd *cobra.Command, _ []string, out io.Writer) error {
			path, _ := cmd.Flags().GetString("file")
			file, err := waiver.LoadOptional(path)
			if err != nil {
				return waiverFailure(err)
			}
			if asJSON {
				return waiverJSON(out, file.Waivers)
			}
			if len(file.Waivers) == 0 {
				_, _ = fmt.Fprintf(out, "No waivers in %s\n", path)
				return nil
			}
			now := waiverNow()
			table := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(table, "ID\tTARGET\tCONTROL\tEXPIRES\tSTATE\tREASON")
			for _, w := range file.Waivers {
				state := "active"
				if w.Expired(now) {
					state = string(waiver.Expired)
				}
				control := w.Control
				if w.Requirement != "" {
					control += " (" + w.Requirement + ")"
				}
				_, _ = fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\n", waiver.Printable(w.ID), waiver.Printable(w.Target),
					waiver.Printable(control), w.Expires, state, waiver.Printable(w.Reason))
			}
			return table.Flush()
		}),
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Print the waivers as JSON")
	setWaiverUsageErrors(cmd)
	return cmd
}
