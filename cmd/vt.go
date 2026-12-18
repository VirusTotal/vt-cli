// Copyright © 2017 The VirusTotal CLI authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cmd

import (
	"fmt"
	"os"

	vt "github.com/VirusTotal/vt-go"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// NewVTCommand creates the `vt` command and its nested children.
func NewVTCommand() *cobra.Command {

	cmd := &cobra.Command{
		Use:   "vt",
		Short: "A command-line tool for interacting with VirusTotal",
		Long:  `A command-line tool for interacting with VirusTotal.`,

		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			if err := viper.BindPFlags(cmd.PersistentFlags()); err != nil {
				return err
			}
			if err := viper.BindPFlags(cmd.Flags()); err != nil {
				return err
			}
			host := viper.GetString("host")
			if host != "" {
				vt.SetHost(host)
			}
			proxy := viper.GetString("proxy")
			if proxy != "" {
				// The API is reached over HTTPS, and Go's transport picks the proxy for an
				// HTTPS request from HTTPS_PROXY or https_proxy; it does not fall back to
				// http_proxy. Both are set so an HTTP request still goes through the same
				// proxy.
				os.Setenv("http_proxy", proxy)
				os.Setenv("https_proxy", proxy)
			}
			if viper.GetBool("verbose") {
				if configFile := viper.ConfigFileUsed(); configFile != "" {
					fmt.Fprintf(os.Stderr, "* Config file: %s\n", configFile)
				}
				if apiKey := viper.GetString("apikey"); apiKey != "" {
					fmt.Fprintf(os.Stderr, "* API key: %s\n", apiKey)
				}
				fmt.Fprintf(os.Stderr, "* API host: %s\n", host)
			}
			return nil
		},
	}

	addAPIKeyFlag(cmd.PersistentFlags())
	addFormatFlag(cmd.PersistentFlags())
	addHostFlag(cmd.PersistentFlags())
	addProxyFlag(cmd.PersistentFlags())
	addSilentFlag(cmd.PersistentFlags())
	addVerboseFlag(cmd.PersistentFlags())

	cmd.AddCommand(NewAnalysisCmd())
	cmd.AddCommand(NewCollectionCmd())
	cmd.AddCommand(NewCompletionCmd())
	cmd.AddCommand(NewDomainCmd())
	cmd.AddCommand(NewDownloadCmd())
	cmd.AddCommand(NewFileCmd())
	cmd.AddCommand(NewGenDocCmd())
	cmd.AddCommand(NewGroupCmd())
	cmd.AddCommand(NewHuntingCmd())
	cmd.AddCommand(NewIOCStreamCmd())
	cmd.AddCommand(NewInitCmd())
	cmd.AddCommand(NewIPCmd())
	cmd.AddCommand(NewMetaCmd())
	cmd.AddCommand(NewRetrohuntCmd())
	cmd.AddCommand(NewScanCmd())
	cmd.AddCommand(NewSearchCmd())
	cmd.AddCommand(NewURLCmd())
	cmd.AddCommand(NewUserCmd())
	cmd.AddCommand(NewVersionCmd())
	cmd.AddCommand(NewMonitorCmd())
	cmd.AddCommand(NewMonitorPartnerCmd())
	cmd.AddCommand(NewThreatProfileCmd())

	return cmd
}
