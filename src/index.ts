import { createInterface } from 'node:readline/promises';

export const provider: Bun.Security.Provider = {
	version: '1',
	async scan({ packages }) {
		const rl = createInterface({
			input: process.stdin,
			output: process.stdout,
		});

		const url = await rl.question('Enter the URL of the threat feed: ');

		rl.close();

		const response = await fetch(url);

		const data = (await response.json()) as Array<{
			package_name: string;
			version: string;
			reason: string;
		}>;

		const results: Bun.Security.Advisory[] = [];

		const packageSet = new Set(packages.map(p => `${p.name}@${p.version}`));

		for (const item of data) {
			if (!packageSet.has(`${item.package_name}@${item.version}`)) {
				continue;
			}

			results.push({
				level: item.reason === 'MALWARE' ? 'fatal' : 'warn',
				package: item.package_name,
				url: null,
				description: null,
			});

			packageSet.delete(`${item.package_name}@${item.version}`);
		}

		return results;
	},
};
